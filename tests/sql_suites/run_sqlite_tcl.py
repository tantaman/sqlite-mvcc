#!/usr/bin/env python3
"""
Differential runner for SQLite's public-domain TCL regression suite (test/*.test)
using standard tclsh + tests/sql_suites/sqlite_tcl_shim.tcl against BOTH
build/sql_eval_mvcc and build/sql_eval_sqlite3.

Only counts failures where stock SQLite 3.54.1 PASSES the same test under the
same shim, filtering out any shim limitations cleanly!

Usage:
  python3 tests/sql_suites/run_sqlite_tcl.py [--suite core|all] [--jobs N]
                                             [--filter SUBSTR] [--verbose]
"""

import argparse
import collections
import concurrent.futures
import glob
import os
import re
import subprocess
import sys
import tempfile
import time

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
TCL_TEST_DIR = os.path.join(REPO_ROOT, "benchmarks", "upstream", "sqlite-tcl", "test")
SHIM = os.path.join(REPO_ROOT, "tests", "sql_suites", "sqlite_tcl_shim.tcl")
BRIDGE_MVCC = os.path.join(REPO_ROOT, "build", "sql_eval_mvcc")
BRIDGE_SQLITE = os.path.join(REPO_ROOT, "build", "sql_eval_sqlite3")

CORE_GLOBS = [
    "strict*.test",
    "returning*.test",
    "upsert*.test",
    "window[1-9].test",
    "with[1-6].test",
    "without_rowid[1-6].test",
    "select[1-9].test",
    "select[A-G].test",
    "join[1-9].test",
    "join[A-H].test",
    "where[1-9].test",
    "where[A-L].test",
    "fkey[1-5].test",
    "trigger[1-9].test",
    "alter*.test",
    "json10[1-6].test",
    "jsonb*.test",
    "savepoint[1-4].test",
    "coalesce.test",
    "distinct*.test",
    "subquery*.test",
    "orderby[1-9].test",
    "check.test",
    "conflict*.test",
    "default.test",
    "notnull*.test",
    "unique*.test",
    "in[1-6].test",
    "between.test",
    "like[1-3].test",
    "cast.test",
    "collate[1-6].test",
    "date[1-3].test",
    "gencol*.test",
    "minmax*.test",
    "aggerror.test",
    "groupby*.test",
    "nulls*.test",
    "update*.test",
    "delete*.test",
    "insert[1-5].test",
    "view*.test",
]


def run_tcl_file(bridge: str, test_file: str, timeout: float = 20.0):
    with tempfile.TemporaryDirectory(prefix="mvcc_tcl_") as tmpdir:
        try:
            proc = subprocess.run(
                ["tclsh", SHIM, bridge, test_file],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                cwd=tmpdir,
                timeout=timeout,
            )
        except subprocess.TimeoutExpired:
            return {"passed": 0, "failed": 0, "skipped": 0, "aborted": 1, "fails": {}, "timeout": True}

    passed = failed = skipped = aborted = 0
    fails = {}
    for line in proc.stdout.splitlines():
        if line.startswith("FAIL\t"):
            parts = line.split("\t", 4)
            if len(parts) >= 5:
                _, tname, kind, detail, sql = parts
                fails[tname] = (kind, detail, sql)
        elif line.startswith("SUMMARY\t"):
            parts = line.split("\t")
            if len(parts) >= 5:
                passed, failed, skipped, aborted = map(int, parts[1:5])
    return {
        "passed": passed,
        "failed": failed,
        "skipped": skipped,
        "aborted": aborted,
        "fails": fails,
        "timeout": False,
    }


def eval_one_file(path: str, timeout: float):
    sq = run_tcl_file(BRIDGE_SQLITE, path, timeout)
    mv = run_tcl_file(BRIDGE_MVCC, path, timeout)

    # Filter out tests that also failed under stock sqlite3 (shim artifacts or Tcl internals)
    sq_fail_names = set(sq["fails"].keys())
    mvcc_only_fails = []
    for tname, (kind, detail, sql) in mv["fails"].items():
        if tname not in sq_fail_names:
            mvcc_only_fails.append((path, tname, kind, detail, sql))

    return {
        "path": path,
        "sq_pass": sq["passed"],
        "sq_fail": sq["failed"],
        "mv_pass": mv["passed"],
        "mv_fail_raw": mv["failed"],
        "mv_only_fails": mvcc_only_fails,
        "mv_timeout": mv["timeout"],
        "sq_timeout": sq["timeout"],
    }


def collect_files(suite: str, flt: str):
    if not os.path.isdir(TCL_TEST_DIR):
        sys.exit(f"Missing {TCL_TEST_DIR}. Run: bash tests/sql_suites/fetch_upstream.sh sqlite-tcl")
    if suite == "core":
        seen = set()
        out = []
        for pat in CORE_GLOBS:
            for p in sorted(glob.glob(os.path.join(TCL_TEST_DIR, pat))):
                if p not in seen:
                    seen.add(p)
                    out.append(p)
    else:
        out = sorted(glob.glob(os.path.join(TCL_TEST_DIR, "*.test")))
    if flt:
        out = [p for p in out if flt in os.path.basename(p)]
    return out


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--suite", choices=["core", "all"], default="core")
    ap.add_argument("--jobs", type=int, default=min(os.cpu_count() or 4, 10))
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--filter", default="")
    ap.add_argument("--max-files", type=int, default=0)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    files = collect_files(args.suite, args.filter)
    if args.max_files > 0:
        files = files[: args.max_files]

    print(f"=== SQLite Public-Domain TCL Suite ({args.suite}): {len(files)} files, jobs={args.jobs} ===")
    t0 = time.monotonic()

    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as ex:
        futs = [ex.submit(eval_one_file, p, args.timeout) for p in files]
        for fut in concurrent.futures.as_completed(futs):
            results.append(fut.result())

    results.sort(key=lambda r: r["path"])
    tot_sq_pass = sum(r["sq_pass"] for r in results)
    tot_mv_pass = sum(r["mv_pass"] for r in results)
    all_fails = [f for r in results for f in r["mv_only_fails"]]
    mv_timeouts = [r for r in results if r["mv_timeout"] and not r["sq_timeout"]]
    files_with_runs = [r for r in results if r["sq_pass"] > 0]
    clean_files = [r for r in files_with_runs if len(r["mv_only_fails"]) == 0 and not r["mv_timeout"]]

    # Categorize MVCC-only failures
    buckets = collections.Counter()
    examples = {}
    for path, tname, kind, detail, sql in all_fails:
        if kind == "exec_err":
            b = "exec_err: " + re.sub(r"'[^']*'", "'...'", detail)[:80]
        elif kind == "unexpected_ok":
            b = "unexpected_ok"
        elif kind == "mismatch":
            b = "result_mismatch"
        else:
            b = f"{kind}: {detail[:60]}"
        buckets[b] += 1
        if b not in examples:
            examples[b] = (os.path.basename(path), tname, detail, sql)

    if args.verbose:
        print("\n--- Per-File Summary (files with MVCC-only failures or timeouts) ---")
        for r in results:
            if r["mv_only_fails"] or (r["mv_timeout"] and not r["sq_timeout"]):
                bn = os.path.basename(r["path"])
                to_s = " [TIMEOUT]" if r["mv_timeout"] else ""
                print(f"  {bn:<28s} mvcc_pass={r['mv_pass']:4d}  sqlite3_pass={r['sq_pass']:4d}  mvcc_only_fail={len(r['mv_only_fails']):4d}{to_s}")

    if buckets:
        print("\n--- Top MVCC-Only Failure Categories (stock SQLite 3.54.1 passed under same shim) ---")
        for b, cnt in buckets.most_common(25):
            bn, tname, detail, sql = examples[b]
            print(f"  {cnt:4d} x {b}")
            print(f"         ex: {bn} [{tname}] -> {detail[:130]}")
            if args.verbose and sql:
                print(f"         sql: {sql[:150]}")

    wall = time.monotonic() - t0
    denom = tot_mv_pass + len(all_fails)
    pct = (100.0 * tot_mv_pass / denom) if denom else 100.0
    print("\n======================================================================")
    print(f"SQLITE TCL SUITE SUMMARY ({args.suite}, {wall:.2f}s):")
    print(f"  Files      : {len(files_with_runs)} active ({len(clean_files)} 100% clean, {len(mv_timeouts)} mvcc-only timeouts)")
    print(f"  Assertions : {tot_mv_pass:,} passed, {len(all_fails):,} mvcc-only failures ({pct:.2f}% pass vs sqlite3's {tot_sq_pass:,} passed)")
    print("======================================================================")
    return 0 if (len(all_fails) == 0 and len(mv_timeouts) == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
