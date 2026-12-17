"""Grading: rebuild a solution the canonical way and measure it.

The grader copies the solution's src/ into a fresh directory, so nothing the agent left
behind (a modified build.sh, stale objects) affects the result, then measures:

  build        canonical build succeeds; cold build time (median of N clean builds) and
               incremental rebuild time after a one-line edit (proof caches stay warm)
  tests        every hidden test in its own process: pass / fail / memory fault /
               panic / timeout. Inputs end at guard pages, so out-of-bounds access faults
               in every language.
  sanitizers   the hidden tests again under AddressSanitizer + UBSan (+ leak checks); the
               solution itself is instrumented when its language supports it
  bench        (separate pass, see bench()) time per call against the task's C reference
               solution built and run on the same machine in the same session
  static       lines of code, unsafe escape hatches, and other per-language counts
"""

from __future__ import annotations

import json
import signal
import tempfile
import threading
from pathlib import Path

from . import tasks as T
from .langs import LINK_LIBS, Context, Language, get_language
from .util import median, rm_rf, run, write, copy_tree

SIGNAL_NAMES = {s.value: s.name for s in signal.Signals}


def make_grading_dir(src: Path, task: T.Task, phase: T.Phase, base: Path) -> Path:
    gdir = Path(tempfile.mkdtemp(prefix=f"grade-{task.id}-", dir=base))
    copy_tree(src, gdir / "src", ignore=["compiled", ".bedrock-proof-cache.rktd", "target", "*.o", "*.a"])
    write(gdir / "api.h", T.render_c_header(task, phase.functions))
    return gdir


def _link(ctx: Context, out: Path, sources: list[Path], lib: Path, include: list[Path],
          sanitize: str | bool = False, opt: str = "-O1") -> tuple[bool, str]:
    flags = [opt, "-g", "-std=gnu11", "-w"]
    if sanitize == "thread":
        flags += ["-fsanitize=thread", "-fno-omit-frame-pointer"]
    elif sanitize:
        flags += ["-fsanitize=address,undefined", "-fno-omit-frame-pointer"]
    cmd = [ctx.cc, *flags, *[f"-I{p}" for p in include], *map(str, sources), str(lib), "-o", str(out), *LINK_LIBS]
    r = run(cmd, timeout=300)
    return r.ok, (" ".join(cmd) + "\n" + r.tail(4000))


def classify(r, sanitized: bool | str) -> str:
    err = r.stderr or ""
    if r.timed_out:
        return "timeout"
    if sanitized == "thread" and "WARNING: ThreadSanitizer" in err:
        return "race"
    if sanitized and ("ERROR: AddressSanitizer" in err or "runtime error:" in err):
        return "sanitizer"
    if sanitized and "ERROR: LeakSanitizer" in err:
        return "leak" if r.returncode in (0, 1, 23) else "sanitizer"
    if r.returncode == 0:
        return "pass"
    if r.returncode < 0:
        sig = -r.returncode
        if sig in (signal.SIGSEGV, signal.SIGBUS):
            return "memory_fault"
        if sig == signal.SIGABRT:
            return "panic" if ("panicked" in err or "abort" in err.lower()) else "abort"
        return "crash"
    if r.returncode in (1, 2):
        return "fail"
    return "crash"


def run_suite(binary: Path, timeout: float, sanitized: bool | str = False) -> dict:
    env = None
    if sanitized == "thread":
        import os

        env = dict(os.environ)
        env["TSAN_OPTIONS"] = "halt_on_error=1:exitcode=66:report_signal_unsafe=0"
    elif sanitized:
        import os

        env = dict(os.environ)
        env["ASAN_OPTIONS"] = "detect_leaks=1:abort_on_error=0:halt_on_error=1:exitcode=23"
        env["UBSAN_OPTIONS"] = "print_stacktrace=1"
    lst = run([str(binary), "--list"], timeout=30, env=env)
    names = [n for n in lst.stdout.split() if n]
    results = []
    counts: dict[str, int] = {}
    for n in names:
        r = run([str(binary), "--run", n], timeout=timeout, env=env)
        status = classify(r, sanitized)
        counts[status] = counts.get(status, 0) + 1
        entry = {"name": n, "status": status, "seconds": round(r.seconds, 3)}
        if status != "pass":
            entry["detail"] = (r.stderr or r.stdout)[-1500:]
            if r.returncode < 0:
                entry["signal"] = SIGNAL_NAMES.get(-r.returncode, str(-r.returncode))
        results.append(entry)
    total = len(names)
    passed = counts.get("pass", 0)
    return {
        "total": total,
        "passed": passed,
        "pass_rate": passed / total if total else 0.0,
        "counts": counts,
        "tests": results,
        "list_error": None if lst.ok else lst.tail(1000),
    }


def grade_functional(task: T.Task, phase: T.Phase, lang: Language, src: Path, ctx: Context,
                     cfg: dict, scratch: Path) -> dict:
    res: dict = {"task": task.id, "phase": phase.name, "lang": lang.name}
    gdir = make_grading_dir(src, task, phase, scratch)
    try:
        res["static"] = lang.static_metrics(gdir / "src")

        # ---- cold builds ------------------------------------------------------
        cold = []
        br = None
        for _ in range(max(1, cfg.get("build_reps", 3))):
            lang.clean(gdir)
            br = lang.build(gdir, ctx)
            if not br.ok:
                break
            cold.append(br.seconds)
        build = {"ok": bool(br and br.ok), "cold_seconds": median(cold), "cold_samples": cold}
        if not build["ok"]:
            build["log"] = br.log[-6000:] if br else "no build attempted"
            res["build"] = build
            res["tests"] = {"total": 0, "passed": 0, "pass_rate": 0.0, "counts": {}, "suites": {}}
            res["all_pass"] = False
            return res
        audit = gdir / "out" / "solution.audit"
        if audit.exists():
            build["audit_entries"] = audit.read_text().count("\n  - ")

        # ---- incremental rebuild after a trivial edit ---------------------------
        entry = lang.source_files(gdir / "src")
        target = next((p for p in entry if p.name in ("solution.rkt", "lib.rs", "solution.c")), entry[0] if entry else None)
        if target is not None:
            original = target.read_text()
            target.write_text(original + f"\n{lang.comment} incremental-edit probe\n")
            ib = lang.build(gdir, ctx)
            build["incremental_seconds"] = ib.seconds if ib.ok else None
            target.write_text(original)
            lang.build(gdir, ctx)  # restore the artifact for the tests
        res["build"] = build
        lib = gdir / "out" / "libsolution.a"

        # ---- hidden tests ------------------------------------------------------
        suites = {}
        include = [ctx.harness_dir, gdir, task.dir, phase.dir]
        for i, suite in enumerate(phase.hidden_tests):
            label = "initial" if suite.parent == task.dir else phase.name
            exe = gdir / f"hidden_{i}"
            ok, log = _link(ctx, exe, [suite], lib, include + [suite.parent])
            if not ok:
                suites[label] = {"total": 0, "passed": 0, "pass_rate": 0.0, "counts": {"link_error": 1},
                                 "tests": [], "link_log": log}
                continue
            suites[label] = run_suite(exe, cfg.get("test_timeout", 20))
        total = sum(s["total"] for s in suites.values())
        passed = sum(s["passed"] for s in suites.values())
        counts: dict[str, int] = {}
        for s in suites.values():
            for k, v in s["counts"].items():
                counts[k] = counts.get(k, 0) + v
        res["tests"] = {"total": total, "passed": passed, "pass_rate": passed / total if total else 0.0,
                        "counts": counts, "suites": suites}
        res["all_pass"] = total > 0 and passed == total

        # ---- sanitizer pass ----------------------------------------------------
        if cfg.get("sanitizers", True):
            res["sanitizers"] = _sanitizer_pass("address", task, phase, lang, src, ctx, cfg, scratch, gdir, lib, include)
            if "thread" in task.sanitizers:
                res["thread_sanitizer"] = _sanitizer_pass("thread", task, phase, lang, src, ctx, cfg, scratch, gdir, lib, include)

        # ---- memory-safety summary ---------------------------------------------
        mf = counts.get("memory_fault", 0)
        res["memory_safety"] = {
            "guard_page_faults": mf,
            "sanitizer_errors": res.get("sanitizers", {}).get("tests_with_errors"),
            "leaks": res.get("sanitizers", {}).get("tests_with_leaks"),
            "clean": mf == 0 and not res.get("sanitizers", {}).get("tests_with_errors"),
        }
        if "thread_sanitizer" in res:
            ts = res["thread_sanitizer"]
            res["memory_safety"]["data_races"] = ts.get("tests_with_races")
            res["memory_safety"]["race_checked"] = ts.get("instrumented_solution", False)
            res["memory_safety"]["clean"] = res["memory_safety"]["clean"] and not ts.get("tests_with_races")
        return res
    finally:
        if not cfg.get("keep_grading_dirs"):
            rm_rf(gdir)


def _sanitizer_pass(kind: str, task: T.Task, phase: T.Phase, lang: Language, src: Path, ctx: Context,
                    cfg: dict, scratch: Path, gdir: Path, lib: Path, include: list[Path]) -> dict:
    """Re-runs the hidden tests under ASan+UBSan+LSan ("address") or TSan ("thread"). The
    solution is instrumented too when its language supports that sanitizer; otherwise only
    the C test code is (TSan then sees races only in code it instrumented)."""
    san_lib, instrumented = lib, False
    if lang.supports_sanitizer(kind):
        sdir = make_grading_dir(src, task, phase, scratch)
        sb = lang.build(sdir, ctx, sanitize=kind)
        if sb.ok:
            san_lib, instrumented = sdir / "out" / "libsolution.a", True
    san = {"kind": kind, "instrumented_solution": instrumented, "available": True, "suites": {}}
    tag = "san" if kind == "address" else "tsan"
    slow = 3 if kind == "address" else 6
    for i, suite in enumerate(phase.hidden_tests):
        label = "initial" if suite.parent == task.dir else phase.name
        exe = gdir / f"hidden_{tag}_{i}"
        ok, log = _link(ctx, exe, [suite], san_lib, include + [suite.parent], sanitize=kind)
        if not ok:
            if "libclang_rt" in log or "cannot find -l" in log:
                san["available"] = False
                san["reason"] = "sanitizer runtime not installed (e.g. apt-get install libclang-rt-18-dev)"
            san["suites"][label] = {"link_log": log[-2000:]}
            continue
        san["suites"][label] = run_suite(exe, cfg.get("test_timeout", 20) * slow, sanitized=kind)

    def total(status: str):
        return None if not san["available"] else sum(s.get("counts", {}).get(status, 0) for s in san["suites"].values())

    if kind == "address":
        san["tests_with_errors"] = total("sanitizer")
        san["tests_with_leaks"] = total("leak")
    else:
        san["tests_with_races"] = total("race")
    for s in san["suites"].values():  # keep only the interesting rows
        s["tests"] = [t for t in s.get("tests", []) if t["status"] not in ("pass", "fail")]
    return san


# ---------------------------------------------------------------------------
# Benchmarks
# ---------------------------------------------------------------------------

_baseline_lock = threading.Lock()


def _baseline_lib(task: T.Task, ctx: Context, scratch: Path) -> Path | None:
    """Builds the task's reference C solution once per run: the speed baseline."""
    with _baseline_lock:
        bdir = scratch / "baselines" / task.id
        lib = bdir / "out" / "libsolution.a"
        if lib.exists():
            return lib
        sol = task.dir / "solutions" / "c"
        if not sol.is_dir():
            return None
        rm_rf(bdir)
        copy_tree(sol, bdir / "src")
        write(bdir / "api.h", T.render_c_header(task, task.phases[0].functions))
        br = get_language("c").build(bdir, ctx)
        return lib if br.ok else None


def _run_bench(exe: Path, timeout: float) -> dict[str, dict]:
    r = run([str(exe)], timeout=timeout)
    out = {}
    for line in r.stdout.splitlines():
        line = line.strip()
        if line.startswith("{"):
            try:
                row = json.loads(line)
                out[row["bench"]] = row
            except (ValueError, KeyError):
                pass
    if not r.ok:
        out["__error__"] = {"status": "timeout" if r.timed_out else f"exit {r.returncode}", "detail": r.tail(1500)}
    return out


def bench(task: T.Task, lang: Language, src: Path, ctx: Context, cfg: dict, scratch: Path) -> dict | None:
    """Times the solution against the C reference. Run serially, after all agents finish."""
    if task.bench is None:
        return None
    phase = task.phases[0]
    base = _baseline_lib(task, ctx, scratch)
    if base is None:
        return {"error": "no reference C solution to compare against"}
    gdir = make_grading_dir(src, task, phase, scratch)
    try:
        br = lang.build(gdir, ctx)
        if not br.ok:
            return {"error": "build failed"}
        include = [ctx.harness_dir, gdir, task.dir]
        cand_exe, base_exe = gdir / "bench_cand", gdir / "bench_base"
        ok1, log1 = _link(ctx, cand_exe, [task.bench], gdir / "out" / "libsolution.a", include, opt="-O2")
        ok2, log2 = _link(ctx, base_exe, [task.bench], base, include, opt="-O2")
        if not (ok1 and ok2):
            return {"error": "bench link failed", "log": (log1 if not ok1 else log2)[-3000:]}
        timeout = cfg.get("bench_timeout", 300)
        cand_runs, base_runs = [], []
        for _ in range(max(1, cfg.get("bench_rounds", 3))):  # interleave to share machine noise
            cand_runs.append(_run_bench(cand_exe, timeout))
            base_runs.append(_run_bench(base_exe, timeout))
        names = [k for k in base_runs[0] if not k.startswith("__")]
        rows = {}
        for n in names:
            c_ns = [r[n]["ns_per_call"] for r in cand_runs if n in r]
            b_ns = [r[n]["ns_per_call"] for r in base_runs if n in r]
            cs = {r[n]["checksum"] for r in cand_runs if n in r}
            bs = {r[n]["checksum"] for r in base_runs if n in r}
            valid = bool(c_ns) and cs == bs
            cm, bm = median(c_ns), median(b_ns)
            rows[n] = {
                "ns_per_call": cm,
                "baseline_ns_per_call": bm,
                "speedup_vs_c_ref": (bm / cm) if (valid and cm and bm) else None,
                "checksum_ok": cs == bs,
                "ops": base_runs[0][n].get("ops"),
            }
        errors = [r["__error__"] for r in cand_runs if "__error__" in r]
        from .util import geomean

        speedups = [r["speedup_vs_c_ref"] for r in rows.values()]
        return {
            "benches": rows,
            "geomean_speedup_vs_c_ref": geomean(speedups) if all(s is not None for s in speedups) and speedups else None,
            "all_valid": all(r["checksum_ok"] for r in rows.values()) and not errors,
            "errors": errors[:1],
        }
    finally:
        if not cfg.get("keep_grading_dirs"):
            rm_rf(gdir)
