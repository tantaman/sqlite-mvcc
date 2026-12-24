#!/usr/bin/env python3
"""
Parallel runner for upstream cwida/sqllogictest (.test) corpus comparing
build/slt_mvcc vs build/slt_sqlite3.

Usage:
  python3 tests/sql_suites/run_slt.py [--tier core|index|random|all]
                                      [--jobs N] [--timeout SEC]
                                      [--compare-sqlite] [--max-files N]
"""

import argparse
import collections
import concurrent.futures
import glob
import os
import re
import subprocess
import sys
import time

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SLT_DIR = os.path.join(REPO_ROOT, "benchmarks", "upstream", "sqllogictest", "test")
SLT_MVCC = os.path.join(REPO_ROOT, "build", "slt_mvcc")
SLT_SQLITE3 = os.path.join(REPO_ROOT, "build", "slt_sqlite3")

LINE_RE = re.compile(
    r"^\S+\s+pass=\s*(\d+)/(\d+)\s+\([^)]+\)\s+fail=(\d+)\s+"
    r"\[stmt_ok_fail=(\d+)\s+stmt_err_ok=(\d+)\s+q_err=(\d+)\s+q_mis=(\d+)\]\s+"
    r"skip=(\d+)\s+([\d.]+)s(.*)$"
)


def collect_files(tier: str):
    if not os.path.isdir(SLT_DIR):
        sys.exit(f"Missing {SLT_DIR}. Run: bash tests/sql_suites/fetch_upstream.sh slt")
    all_files = sorted(glob.glob(os.path.join(SLT_DIR, "**", "*.test"), recursive=True))
    rel = lambda p: os.path.relpath(p, SLT_DIR)
    if tier == "core":
        return [p for p in all_files if not rel(p).startswith(("index/", "random/"))]
    if tier == "index":
        return [p for p in all_files if rel(p).startswith("index/")]
    if tier == "random":
        return [p for p in all_files if rel(p).startswith("random/")]
    if tier == "sample":
        core = [p for p in all_files if not rel(p).startswith(("index/", "random/"))]
        # Pick 2 files from each subdirectory under index/ and random/
        by_dir = collections.defaultdict(list)
        for p in all_files:
            r = rel(p)
            if r.startswith(("index/", "random/")):
                by_dir[os.path.dirname(r)].append(p)
        sampled = []
        for d in sorted(by_dir):
            sampled.extend(by_dir[d][:2])
        return core + sampled
    if tier == "all":
        return all_files
    sys.exit(f"Unknown tier: {tier}")


def run_one(binary: str, path: str, timeout_sec: float, quiet: bool):
    cmd = [binary]
    if quiet:
        cmd.append("--quiet")
    else:
        cmd.extend(["--max-fail-print", "5"])
    if timeout_sec > 0:
        cmd.extend(["--timeout-sec", str(timeout_sec)])
    cmd.append(path)
    t0 = time.monotonic()
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=max(timeout_sec + 30.0, 120.0) if timeout_sec > 0 else 600.0,
        )
    except subprocess.TimeoutExpired:
        return {
            "path": path,
            "rc": -99,
            "passed": 0,
            "total": 0,
            "failed": 1,
            "skipped": 0,
            "elapsed": time.monotonic() - t0,
            "timed_out": True,
            "crashed": False,
            "failures": ["HARD TIMEOUT"],
        }

    elapsed = time.monotonic() - t0
    passed = total = failed = skipped = 0
    timed_out = False
    failures = []
    for line in proc.stdout.splitlines():
        if line.startswith("TOTAL"):
            continue
        m = LINE_RE.match(line)
        if m:
            passed = int(m.group(1))
            total = int(m.group(2))
            failed = int(m.group(3))
            skipped = int(m.group(8))
            if "[TIMEOUT]" in m.group(10):
                timed_out = True
        elif line.strip().startswith("FAIL [") or "x [" in line:
            failures.append(line.strip())

    crashed = proc.returncode < 0 or (proc.returncode not in (0, 1))
    if crashed and not failures:
        failures.append(f"CRASH rc={proc.returncode} stderr={proc.stderr.strip()[:200]}")

    return {
        "path": path,
        "rc": proc.returncode,
        "passed": passed,
        "total": total,
        "failed": failed,
        "skipped": skipped,
        "elapsed": elapsed,
        "timed_out": timed_out,
        "crashed": crashed,
        "failures": failures,
    }


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--tier", choices=["core", "sample", "index", "random", "all"], default="sample")
    ap.add_argument("--jobs", type=int, default=min(os.cpu_count() or 4, 12))
    ap.add_argument("--timeout", type=float, default=30.0, help="Per-file query timeout (seconds)")
    ap.add_argument("--compare-sqlite", action="store_true", help="Also run failing files on slt_sqlite3")
    ap.add_argument("--max-files", type=int, default=0)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    if not os.path.isfile(SLT_MVCC):
        sys.exit(f"Missing {SLT_MVCC}. Run: make slt")

    files = collect_files(args.tier)
    if args.max_files > 0:
        files = files[: args.max_files]

    print(f"=== sqllogictest ({args.tier}): {len(files)} files, jobs={args.jobs}, timeout={args.timeout}s ===")
    t0 = time.monotonic()

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as ex:
        futs = {ex.submit(run_one, SLT_MVCC, f, args.timeout, not args.verbose): f for f in files}
        done = 0
        for fut in concurrent.futures.as_completed(futs):
            r = fut.result()
            results.append(r)
            done += 1
            if r["failed"] > 0 or r["crashed"] or r["timed_out"]:
                rel = os.path.relpath(r["path"], SLT_DIR)
                tag = "CRASH" if r["crashed"] else ("TIMEOUT" if r["timed_out"] else "FAIL")
                print(f"  [{tag:7s}] {rel:<52s} pass={r['passed']}/{r['total']} fail={r['failed']} ({r['elapsed']:.2f}s)")
            elif done % 50 == 0:
                print(f"  ... {done}/{len(files)} files completed ({time.monotonic() - t0:.1f}s)")

    results.sort(key=lambda r: r["path"])
    tot_pass = sum(r["passed"] for r in results)
    tot_total = sum(r["total"] for r in results)
    tot_fail = sum(r["failed"] for r in results)
    tot_skip = sum(r["skipped"] for r in results)
    failing = [r for r in results if r["failed"] > 0 or r["crashed"]]
    timed_out = [r for r in results if r["timed_out"]]
    crashed = [r for r in results if r["crashed"]]

    # Re-run failing files verbosely (and optionally against stock sqlite3) to categorize failures
    if failing:
        print(f"\n--- Inspecting {len(failing)} failing files (and comparing with slt_sqlite3) ---")
        cause_counts = collections.Counter()
        mvcc_only_fails = 0
        both_fail = 0
        for r in failing[:30]:
            rel = os.path.relpath(r["path"], SLT_DIR)
            det = run_one(SLT_MVCC, r["path"], args.timeout, quiet=False)
            sq_info = ""
            if args.compare_sqlite and os.path.isfile(SLT_SQLITE3):
                sq = run_one(SLT_SQLITE3, r["path"], args.timeout, quiet=True)
                sq_info = f" | sqlite3: pass={sq['passed']}/{sq['total']} fail={sq['failed']}"
                if sq["failed"] > 0:
                    both_fail += 1
                else:
                    mvcc_only_fails += 1
            print(f"\n  FILE: {rel} (mvcc: pass={det['passed']}/{det['total']} fail={det['failed']}{sq_info})")
            for line in det["failures"][:6]:
                print(f"    {line}")
                if line.startswith("FAIL ["):
                    m = re.search(r"FAIL \[([^\]]+)\].*?: (.*)", line)
                    if m:
                        cause_counts[(m.group(1), m.group(2)[:80])] += 1

        if args.compare_sqlite:
            print(f"\n  Differential (top {min(len(failing),30)} failing files): mvcc_only_fail={mvcc_only_fails}, both_fail={both_fail}")

    wall = time.monotonic() - t0
    pct = (100.0 * tot_pass / tot_total) if tot_total else 100.0
    print("\n======================================================================")
    print(f"SLT SUMMARY ({args.tier}): {len(files)} files in {wall:.2f}s")
    print(f"  Checks : {tot_pass:,} / {tot_total:,} passed ({pct:.4f}%), {tot_fail:,} failed, {tot_skip:,} skipped")
    print(f"  Files  : {len(files) - len(failing) - len(timed_out)} clean, {len(failing)} failed, {len(timed_out)} timed out, {len(crashed)} crashed")
    print("======================================================================")
    return 0 if (tot_fail == 0 and len(crashed) == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
