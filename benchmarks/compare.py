#!/usr/bin/env python3
"""Compare Bedrock MVCC with stock SQLite or with an earlier MVCC build.

Runs each engine several times (alternating, to spread out thermal / background
noise), takes the median per test and prints GitHub-flavoured Markdown tables.

    make all bakeoff speedtest1 SQLITE_PREFIX=$(brew --prefix sqlite)
    python3 benchmarks/compare.py --verify        # everything, 5 runs
    python3 benchmarks/compare.py speedtest1 -n 3 # just SQLite's speedtest1
    python3 benchmarks/compare.py speedtest1 --memory  # :memory: databases
    python3 benchmarks/compare.py concurrency
    python3 benchmarks/compare.py speedtest1 volcano --baseline-build-dir old/build

Suites
  speedtest1   SQLite's own, unmodified speedtest1.c (build/speedtest1_*),
               testsets main / cte / fp / parsenumber. Lower time is better.
  concurrency  Multi-threaded tests 600..630 from benchmarks/bakeoff.c
               (our own, not SQLite's). Higher throughput is better.
  volcano      Compare two MVCC builds on V01..V20 with row counts and checksums.
"""
import argparse
import csv
from dataclasses import dataclass
import io
import math
import os
import re
import statistics
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
ST1_TESTSETS = ["main", "cte", "fp", "parsenumber"]
ST1_LINE = re.compile(r"^\s*(\d+) - (.*?)\.{2,}\s+(\d+(?:\.\d+)?)s\s*$")
ST1_TOTAL = re.compile(r"^\s*TOTAL\.{2,}\s+\d+(?:\.\d+)?s\s*$", re.M)
ST1_HASH = re.compile(r"^Verification Hash:\s+(\d+ [a-fA-F0-9]+)\s*$", re.M)


@dataclass(frozen=True)
class Engine:
    label: str
    build: str
    name: str

    def exe(self, suite):
        binary = "volcano_bench" if suite == "volcano" else f"{suite}_{self.name}"
        return os.path.join(self.build, binary)


def engines(build, baseline):
    if baseline:
        return Engine("Baseline", baseline, "mvcc"), Engine("Candidate", build, "mvcc")
    return Engine("SQLite", build, "sqlite3"), Engine("MVCC", build, "mvcc")


def run(cmd):
    with tempfile.TemporaryDirectory(prefix="compare-") as tmp:
        p = subprocess.run(cmd, cwd=tmp, capture_output=True, text=True)
    if p.returncode or "SQL error" in p.stdout + p.stderr:
        raise RuntimeError(f"{' '.join(cmd)} exited {p.returncode}\n"
                           f"{p.stdout[-1000:]}{p.stderr[-1000:]}")
    return p.stdout


def parse_speedtest(out, label, verify):
    rows = {}
    for line in out.splitlines():
        m = ST1_LINE.match(line)
        if m:
            tid = int(m[1])
            if tid in rows:
                raise RuntimeError(f"{label} repeated test {tid}")
            rows[tid] = (m[2], float(m[3]))
        elif re.match(r"^\s*\d+ - ", line):
            raise RuntimeError(f"{label} malformed result {line!r}")
    if not rows or not ST1_TOTAL.search(out):
        raise RuntimeError(f"{label} incomplete speedtest1 output")
    hashes = ST1_HASH.findall(out)
    if verify and len(hashes) != 1:
        raise RuntimeError(f"{label} expected one verification hash")
    return rows, hashes[0] if verify else None


def st1_once(build, engine, testset, size, verify=False, memory=False):
    exe = os.path.join(build, f"speedtest1_{engine}")
    cmd = [exe, "--size", str(size), "--testset", testset]
    if not memory:
        cmd += ["--journal", "wal"]
    if verify:
        cmd.append("--verify")
    return parse_speedtest(run(cmd + [":memory:" if memory else "t.db"]), f"{engine} {testset}", verify)


def fmt_ms(sec):
    # speedtest1 reports whole milliseconds, but an even run count can
    # give half-millisecond medians even for the longer workloads.
    return f"{sec * 1000:.1f}"


def speedup(a, b, *, show_delta=False):
    if not a or not b:
        return "below timer resolution"
    if a == b:
        return "tie"
    if show_delta:
        return f"{(b / a - 1) * 100:+.2f}% time"
    return f"{a/b:.2f}x faster" if a > b else f"{b/a:.2f}x slower"


def report_times(pair, samples, titles, unit, fmt):
    left, right = (eng.label for eng in pair)
    same_engine = pair[0].name == pair[1].name
    print(f"| test | description | {left} ({unit}) | {right} ({unit}) | {right} vs {left} |")
    print("|-----:|:------------|------------:|----------:|---------------:|")
    total_a = total_b = 0.0
    for tid in sorted(titles):
        if tid in (980, 990):  # speedtest1 integrity_check and ANALYZE are maintenance
            continue
        a, b = (statistics.median(samples[eng][tid]) for eng in pair)
        total_a += a
        total_b += b
        print(f"| {tid} | {titles[tid]} | {fmt(a)} | {fmt(b)} | "
              f"{speedup(a, b, show_delta=same_engine)} |")
    print(f"| | **sum of workload medians** | **{fmt(total_a)}** | "
          f"**{fmt(total_b)}** | **{speedup(total_a, total_b, show_delta=same_engine)}** |\n")


def suite_speedtest1(build, runs, size, verify, baseline=None, memory=False):
    pair = engines(build, baseline)
    verify = verify or baseline is not None
    where = ":memory:" if memory else "--journal wal, default sync"
    print(f"### speedtest1 (SQLite's own, unmodified), --size {size}, "
          f"median of {runs} runs, {where}, lower is better\n")
    for ts in ST1_TESTSETS:
        samples = {eng: {} for eng in pair}
        titles = None
        digest = None
        # Run hash verification separately. It adds per-result work to timed cases.
        for trial in range(-1 if verify else 0, runs):
            checking = trial < 0
            for eng in (pair if trial % 2 == 0 else pair[::-1]):
                rows, result = st1_once(eng.build, eng.name, ts, size, checking, memory)
                cases = {tid: title for tid, (title, _) in rows.items()}
                if titles is None:
                    titles = cases
                if titles != cases:
                    raise RuntimeError(f"{eng.label} {ts} cases changed: {titles.items() ^ cases.items()}")
                if checking:
                    if digest is not None and digest != result:
                        raise RuntimeError(f"{ts} verification mismatch: {digest} vs {result}")
                    digest = result
                    continue
                for tid, (_, secs) in rows.items():
                    samples[eng].setdefault(tid, []).append(secs)
        print(f"**testset `{ts}`**\n")
        if verify:
            print(f"Matching upstream verification hash `{digest}`\n")
        report_times(pair, samples, titles, "ms", fmt_ms)


VOLCANO_IDS = {f"V{i:02}" for i in range(1, 21)}


def parse_volcano(out, label):
    reader = csv.reader(io.StringIO(out))
    if next(reader, []) != "id,name,engine,rows,median_us,min_us,checksum".split(","):
        raise RuntimeError(f"{label} invalid Volcano header")
    results = {}
    times = {}
    for tid, name, _, count, med, minimum, checksum in reader:
        elapsed, best = float(med), float(minimum)
        if (tid in times or not name or int(count) < 0 or not math.isfinite(elapsed)
                or not 0 <= best <= elapsed or not re.fullmatch("[0-9a-fA-F]{16}", checksum)):
            raise RuntimeError(f"{label} invalid or repeated Volcano result {tid}")
        results[tid] = (name, int(count), checksum)
        times[tid] = elapsed
    if times.keys() != VOLCANO_IDS:
        raise RuntimeError(f"{label} unexpected Volcano test list: {times.keys() ^ VOLCANO_IDS}")
    return results, times


def suite_volcano(build, runs, scale, baseline):
    pair = engines(build, baseline)
    samples = {eng: {} for eng in pair}
    expected = None
    for trial in range(runs):
        for eng in (pair if trial % 2 == 0 else pair[::-1]):
            out = run([eng.exe("volcano"), "--scale", str(scale), "--runs", "7", "--csv"])
            results, times = parse_volcano(out, eng.label)
            if expected is None:
                expected = results
            if results != expected:
                bad = sorted(tid for tid in results if results[tid] != expected[tid])
                raise RuntimeError(f"{eng.label} Volcano result mismatch for {bad}")
            for tid, us in times.items():
                samples[eng].setdefault(tid, []).append(us)
    print(f"### Volcano, --scale {scale}, {runs} trials of 7 runs, lower is better\n")
    print("All 20 row counts and checksums matched on every trial.\n")
    report_times(pair, samples, {k: v[0] for k, v in expected.items()}, "µs", "{:.1f}".format)


CONC_ROW = re.compile(r"^\s*(6\d\d[a-c]?)\s*\|\s*(.*?)\s*\|\s*[\d.]+\s*\|\s*(.*?)\s*\|\s*(\w+)\s*$")


# Expected test IDs and metrics. A partial run must never produce a speedup.
CONC_METRICS = {
    **{f"600{s}": [("", "ops_s")] for s in "abc"},
    **{f"610{s}": [("", "scans_s")] for s in "abc"},
    "620": [("reads/s", "r_ops_s"), ("writer commits/s", "w_com_s")],
    **{f"630{s}": [("", "com_s")] for s in "abc"},
}


def parse_concurrency(out, engine):
    rows = {}
    for line in out.splitlines():
        m = CONC_ROW.match(line)
        if not m:
            continue
        tid, name, metric, status = m.groups()
        kv = dict(re.findall(r"(\w+)=([\d.]+)", metric))
        if status != "OK" or kv.get("err") != "0" or tid in rows:
            raise RuntimeError(f"{engine} failed or repeated result {line!r}")
        if tid not in CONC_METRICS or any(float(kv.get(k, 0)) <= 0 for _, k in CONC_METRICS[tid]):
            raise RuntimeError(f"{engine} invalid metrics {line!r}")
        rows[tid] = (name, kv)
    if rows.keys() != CONC_METRICS.keys():
        raise RuntimeError(f"{engine} missing tests {CONC_METRICS.keys() - rows.keys()}")
    return rows


def suite_concurrency(build, runs, scale, baseline=None):
    pair = engines(build, baseline)
    print(f"### Concurrency (tests 600-630 in benchmarks/bakeoff.c), "
          f"median of {runs} runs, higher is better\n")
    samples = {eng: {} for eng in pair}
    names = {}
    for trial in range(runs):
        for eng in (pair if trial % 2 == 0 else pair[::-1]):
            exe = eng.exe("bakeoff")
            out = run([exe, "--scale", str(scale), "--concurrency"])
            for tid, (name, kv) in parse_concurrency(out, eng.label).items():
                if names.setdefault(tid, name) != name:
                    raise RuntimeError(f"{eng.label} workload changed for {tid}")
                for label, key in CONC_METRICS[tid]:
                    samples[eng].setdefault((tid, label), []).append(float(kv[key]))
    left, right = (eng.label for eng in pair)
    print(f"| test | workload | {left} (/s) | {right} (/s) | {right} vs {left} |")
    print("|-----:|:---------|------------:|----------:|---------------:|")
    for tid, label in sorted(samples[pair[0]]):
        a, b = (statistics.median(samples[eng][tid, label]) for eng in pair)
        name = re.sub(r"\s*\(.*\)$", "", names[tid])
        name = f"{name} — {label}" if label else name
        print(f"| {tid} | {name} | {a:,.0f} | {b:,.0f} | {b/a:.2f}x |")
    print()


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("suites", nargs="*", help="speedtest1, concurrency (defaults) or volcano")
    ap.add_argument("-n", "--runs", type=int, default=5)
    ap.add_argument("--size", type=int, default=100, help="speedtest1 --size (default 100)")
    ap.add_argument("--scale", type=int, default=100, help="bakeoff and volcano --scale (default 100)")
    ap.add_argument("--build-dir", default=os.path.join(ROOT, "build"), help="directory with benchmark binaries")
    ap.add_argument("--baseline-build-dir", help="compare against an earlier MVCC build, verifying hashes")
    ap.add_argument("--verify", action="store_true", help="compare upstream hashes in separate untimed runs")
    ap.add_argument("--memory", action="store_true", help="run speedtest1 on :memory: databases")
    a = ap.parse_args()
    if min(a.runs, a.size, a.scale) <= 0:
        ap.error("runs, size, and scale must all be positive")
    build = os.path.abspath(a.build_dir)
    baseline = os.path.abspath(a.baseline_build_dir) if a.baseline_build_dir else None
    suites = a.suites or ["speedtest1", "concurrency"]
    targets = {"speedtest1": "speedtest1", "concurrency": "bakeoff", "volcano": "volcano"}
    bad = [s for s in suites if s not in targets]
    if bad:
        ap.error(f"unknown suite(s): {bad}")
    if "volcano" in suites and not baseline:
        ap.error("volcano requires --baseline-build-dir (checksums depend on scan order)")
    need = [eng.exe(targets[s]) for s in suites for eng in engines(build, baseline)]
    missing = [n for n in need if not os.path.isfile(n)]
    if missing:
        sys.exit(f"missing benchmark binaries: {missing}")
    if baseline:
        print(f"Baseline `{baseline}` and candidate `{build}`\n")
    if "speedtest1" in suites:
        suite_speedtest1(build, a.runs, a.size, a.verify, baseline, a.memory)
    if "volcano" in suites:
        suite_volcano(build, a.runs, a.scale, baseline)
    if "concurrency" in suites:
        suite_concurrency(build, a.runs, a.scale, baseline)


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, csv.Error) as exc:
        sys.exit(f"Benchmark failed: {exc}")
