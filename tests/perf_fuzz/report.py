#!/usr/bin/env python3
"""Turn perf_fuzz records into a Markdown report.

    build/perf_fuzz --seed 1 --out run.jsonl
    python3 tests/perf_fuzz/report.py run.jsonl [more.jsonl ...]
    python3 tests/perf_fuzz/report.py new.jsonl --base old.jsonl

With --base, cases with the same ring, seed, number and storage are compared,
and the exit status is 1 if one got worse. Counts (allocations, peak heap, rows
scanned) repeat exactly, so a small change in them is reported. Times need a
large one. If each run used one storage, and not the same one, the two storages
are compared, by time alone.
"""
import argparse
import json
import sys
from collections import defaultdict
from statistics import median

SECTIONS = [
    ("Wrong answers and errors", {"wrong-answer", "float-changed", "crash", "error"}),
    ("Concurrency", {"database-contention", "process-contention", "daemon-contention", "writers-slow-down",
                     "writer-slows-readers", "reader-stall", "commit-stall", "false-conflict", "head-of-line"}),
    ("Reads with nothing cached", {"cold-reads"}),
    ("Slow queries", {"growth", "slow", "timeout", "daemon-overhead", "extra-sort"}),
    ("Memory", {"memory"}),
]

# A slow query is filed under the first of these that it contains, and the
# replay shows the rest.
CLAUSES = ["row value", "recursive CTE", "join to a CTE or subquery", "correlated subquery", "CTE or subquery",
           "IN (SELECT)", "scalar subquery", "window", "set operation", "distinct", "write",
           ("order by", "limit"), "group by", "join", "order by"]


def main_cause(finding):
    parts = finding["cause"].split(", ")
    if finding["ring"] == "store":
        for clause in CLAUSES:
            wanted = [clause] if isinstance(clause, str) else clause
            if all(w in parts for w in wanted):
                cause = " with ".join(wanted)
                # A drive and an object store are too far apart to share a worst case.
                return cause + " on " + finding["storage"] if finding["kind"] == "cold-reads" else cause
    return finding["cause"]


def load(paths):
    """Returns the findings and the case records, each marked with its seed."""
    findings, cases, metas = [], {}, []
    for path in paths:
        seed = None
        with open(path) as f:
            for line in f:
                r = json.loads(line)
                if r["type"] == "meta":
                    seed = r["seed"]
                    metas.append(r)
                elif r["type"] == "finding":
                    findings.append({**r, "seed": seed})
                else:
                    cases[r["type"], seed, r["case"], r["storage"]] = r
    return findings, cases, metas


def storages(cases):
    return sorted({key[3] for key in cases}, key=["file", "memory", "object"].index)


def cell(text, limit=360):
    text = " ".join(str(text).split()).replace("|", "\\|")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def replay(ring, seed, case, storage):
    return "%s --seed %d --case %d%s" % (ring, seed, case, "" if storage == "file" else " --storage " + storage)


def by_storage(cases, used):
    """The speed of each storage, over the cases that ran on all of them."""
    def middle(ring, value):
        """One median per storage, or None if the ring has no such number."""
        ids = {key[1:3] for key in cases if key[0] == ring}
        rows = [[value(cases.get((ring, *i, s), {})) for s in used] for i in ids]
        rows = [r for r in rows if None not in r]
        return [median(column) for column in zip(*rows)] if rows else None

    def cold(c):
        if not c:
            return None
        if "cold" in c:
            return c["cold"]
        return {} if c.get("storage") == "memory" else None

    def runs(write, field):
        def value(c):
            # Only writers count conflicts.
            return field(c) if "together" in c and ("conflict_rate" in c) == write else None
        return value

    def rate(which):
        return lambda c: c[which]["per_s"]

    lines = [
        ("CPU time per query, us", middle("store", lambda c: c["mvcc"][-1]["cpu_us"] if "mvcc" in c else None)),
        ("Wait of a query with nothing cached, ms",
         middle("store", lambda c: None if cold(c) is None else cold(c).get("wait_us", 0) / 1000)),
        ("Reads of a query with nothing cached",
         middle("store", lambda c: None if cold(c) is None or cold(c).get("reads", 0) < 0 else cold(c).get("reads", 0))),
    ]
    for ring in ("threads", "daemon"):
        name = "threads" if ring == "threads" else "clients of the daemon"
        lines += [
            ("Reads per second, one of the %s" % name, middle(ring, runs(False, rate("alone")))),
            ("Reads per second, all %s" % name, middle(ring, runs(False, rate("together")))),
            ("Commits per second, one of the %s" % name, middle(ring, runs(True, rate("alone")))),
            ("Commits per second, all %s" % name, middle(ring, runs(True, rate("together")))),
            ("Longest commit, all %s, ms" % name,
             middle(ring, runs(True, lambda c: c["together"]["max_us"] / 1000))),
        ]
    if len(used) < 2 or not any(row for _, row in lines):
        return
    print("## The same cases on each storage\n")
    print("Medians over the cases.\n")
    print("| | %s |\n|---|%s" % (" | ".join(used), "--:|" * len(used)))
    for title, row in lines:
        if row:
            print("| %s | %s |" % (title, " | ".join("%.3g" % v if v < 1000 else "{:,.0f}".format(v) for v in row)))
    print()


def summarize(findings, cases, metas):
    rings = defaultdict(int)
    for ring, seed, case in {key[:3] for key in cases}:
        rings[ring] += 1
    used = storages(cases)
    print("# perf_fuzz report\n")
    revs = sorted({m["rev"] for m in metas if m["rev"]})
    print("%s, seeds %s, %d CPUs%s.\n" % (
        ", ".join("%d %s cases" % (n, ring) for ring, n in sorted(rings.items())),
        ", ".join(map(str, sorted({m["seed"] for m in metas}))), metas[0]["cpus"],
        ", revision " + ", ".join(revs) if revs else ""))
    print("Storage, with the time of one durable commit:\n")
    for s in used:
        for where in sorted({m["storage"][s]["where"] for m in metas if s in m["storage"]}):
            ms = median(m["storage"][s]["commit_us"] for m in metas
                        if s in m["storage"] and m["storage"][s]["where"] == where) / 1000
            print("- `%s`: %s, %.2f ms" % (s, where, ms))
    print()
    for title, kinds in SECTIONS:
        groups = defaultdict(list)
        for f in findings:
            if f["kind"] in kinds:
                groups[f["kind"], main_cause(f)].append(f)
        if not groups:
            continue
        print("## %s\n" % title)
        head = ["Kind", "Cause", "Cases"] + (["Storage"] if len(used) > 1 else []) + ["Worst", "Example", "Replay"]
        print("| %s |\n|%s" % (" | ".join(head), "---|" * len(head)))
        ranked = sorted(groups.items(), key=lambda g: (-len(g[1]), -max(f["score"] for f in g[1])))
        for (kind, cause), fs in ranked:
            worst = max(fs, key=lambda f: f["score"])
            row = [kind, cell(cause), str(len({(f["ring"], f["seed"], f["case"]) for f in fs}))]
            if len(used) > 1:
                row.append(", ".join(s for s in used if any(f["storage"] == s for f in fs)))
            row += ["%.1fx" % worst["score"], cell(worst["detail"]),
                    "`%s`" % replay(worst["ring"], worst["seed"], worst["case"], worst["storage"])]
            print("| %s |" % " | ".join(row))
        print()
    by_storage(cases, used)
    store = [c for key, c in cases.items() if key[0] == "store" and "mvcc" in c]
    if store:
        streaming = sum(c["mvcc"][-1]["engine"] == 2 for c in store)
        silent = sum(c["silent"] for c in store)
        print("## What the engine reports about itself\n")
        print("%d of %d queries ran in the streaming executor, the others were materialized. In %d the cost grew "
              "with the data while `sqlite3_stmt_status` counted no rows scanned and no sorts.\n"
              % (streaming, len(store), silent))


# A case near a limit gets one of these in some runs and not in others, so
# worse() goes by the numbers instead.
BY_THRESHOLD = {"growth", "slow", "memory", "extra-sort", "daemon-overhead", "database-contention",
                "process-contention", "daemon-contention", "writers-slow-down", "writer-slows-readers",
                "commit-stall", "cold-reads"}


def worse(old, new):
    """What got worse between two records of the same case."""
    same_storage = old["storage"] == new["storage"]
    out = []
    if new.get("kind") not in BY_THRESHOLD | {None, old.get("kind")}:
        out.append("now %s" % new["kind"])
    if "mvcc" in old and "mvcc" in new and len(old["mvcc"]) == len(new["mvcc"]):
        a, b = old["mvcc"][-1], new["mvcc"][-1]
        for key, slack in (("allocs", 200), ("peak_bytes", 65536), ("scan", 100), ("sort", 100)):
            if same_storage and a[key] >= 0 and b[key] > a[key] * 1.2 + slack:
                out.append("%s %d to %d" % (key, a[key], b[key]))
        if b["cpu_us"] > a["cpu_us"] * 1.6 + 100:
            out.append("CPU %.0f to %.0f us" % (a["cpu_us"], b["cpu_us"]))
    if "cold" in old and "cold" in new:
        a, b = old["cold"], new["cold"]
        if same_storage and a["reads"] >= 0 and b["reads"] >= 0 and b["reads"] > a["reads"] * 1.3 + 10:
            out.append("reads with nothing cached %d to %d" % (a["reads"], b["reads"]))
        if b["wait_us"] > a["wait_us"] * 1.6 + 5000:
            out.append("wait with nothing cached %.1f to %.1f ms" % (a["wait_us"] / 1000, b["wait_us"] / 1000))
    if "together" in old and "together" in new:
        a = old["together"]["per_s"] / max(old["alone"]["per_s"], 1)
        b = new["together"]["per_s"] / max(new["alone"]["per_s"], 1)
        if b < a * 0.6:
            out.append("speed with many threads %.1fx to %.1fx of one" % (a, b))
        if new["alone"]["per_s"] < old["alone"]["per_s"] * 0.6:
            out.append("%.0f to %.0f per second" % (old["alone"]["per_s"], new["alone"]["per_s"]))
    return out


def compare(old, new):
    was, now = storages(old), storages(new)
    print("## Compared with the base\n")
    if len(was) == len(now) == 1 and was != now:
        print("The base ran on `%s` storage and this run on `%s`.\n" % (was[0], now[0]))
        old = {key[:3] + (now[0],): r for key, r in old.items()}
    both = sorted(set(old) & set(new))
    if not both:
        print("The two runs share no cases. Use the same --seed and --storage.\n")
        return True
    changed = [key for key in both if old[key]["sql"] != new[key]["sql"]]
    rows = [(key, worse(old[key], new[key])) for key in both if key not in changed]
    better = sum(bool(old[key].get("kind")) and not new[key].get("kind") for key in both)
    rows = [r for r in rows if r[1]]
    print("%d cases in both, %d got worse, %d problems went away%s.\n" % (
        len(both), len(rows), better,
        ", %d skipped because they ran another query" % len(changed) if changed else ""))
    if rows:
        print("| Case | Change | Query |\n|---|---|---|")
        for key, what in rows:
            print("| `%s` | %s | %s |" % (replay(*key), cell("; ".join(what)), cell(new[key]["shape"])))
        print()
    return not rows


def main():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("runs", nargs="+", help="files written by perf_fuzz --out")
    p.add_argument("--base", nargs="+", help="files from an earlier build")
    args = p.parse_args()
    findings, cases, metas = load(args.runs)
    summarize(findings, cases, metas)
    if args.base and not compare(load(args.base)[1], cases):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
