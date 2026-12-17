"""Aggregates a run's trial.json files into summary.json and report.md.

Headline questions, one row per language:
  can it do it?        solve rate: trials whose final code passes every hidden test
  more correct?        mean hidden-test pass rate; memory faults; sanitizer findings
  more performant?     geometric-mean speed relative to an optimized C reference
                       (> 1 is faster than the reference), over solved trials only
  faster to compile?   cold build and incremental rebuild of the final solution, plus the
                       time the agent spent waiting on its own builds
  cheaper to write?    agent turns, cost, wall time, output tokens, failed builds
  maintainable?        the follow-up change request: solve rate, regressions, cost, diff size
"""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path

from .util import dump_json, geomean, mean, median, wilson_interval


def load_trials(run_dir: Path) -> list[dict]:
    trials = []
    for p in sorted(run_dir.glob("*/*/t*/trial.json")):
        try:
            trials.append(json.loads(p.read_text()))
        except ValueError:
            pass
    return trials


def _phase(t: dict, name: str) -> dict | None:
    return (t.get("phases") or {}).get(name)


def phase_metrics(trials: list[dict], name: str) -> dict:
    rows = [(t, _phase(t, name)) for t in trials]
    rows = [(t, p) for t, p in rows if p]
    n = len(rows)
    if n == 0:
        return {"n": 0}
    solved = [p["grade"]["all_pass"] for _, p in rows]
    built = [p["grade"]["build_ok"] for _, p in rows]
    agent = [p["agent"] for _, p in rows]
    blog = [p.get("agent_build_log", {}) for _, p in rows]
    g = [p["grade"] for _, p in rows]
    k = sum(solved)
    m = {
        "n": n,
        "solved": k,
        "solve_rate": k / n,
        "solve_rate_ci95": wilson_interval(k, n),
        "build_rate": sum(built) / n,
        "mean_pass_rate": mean([x["pass_rate"] for x in g]),
        "trials_with_memory_faults": sum(1 for x in g if (x.get("guard_page_faults") or 0) > 0),
        "trials_with_sanitizer_errors": sum(1 for x in g if (x.get("sanitizer_errors") or 0) > 0),
        "trials_with_leaks": sum(1 for x in g if (x.get("leaks") or 0) > 0),
        "trials_with_data_races": sum(1 for x in g if (x.get("data_races") or 0) > 0),
        "trials_race_checked": sum(1 for x in g if x.get("race_checked")),
        "trials_with_timeouts": sum(1 for x in g if x.get("status_counts", {}).get("timeout")),
        "median_cold_build_s": median([x.get("cold_build_seconds") for x in g]),
        "median_incremental_build_s": median([x.get("incremental_build_seconds") for x in g]),
        "median_turns": median([a.get("turns") for a in agent]),
        "median_cost_usd": median([a.get("cost_usd") for a in agent]),
        "total_cost_usd": sum(a.get("cost_usd") or 0 for a in agent),
        "median_agent_seconds": median([a.get("seconds") for a in agent]),
        "median_output_tokens": median([(a.get("tokens") or {}).get("output") for a in agent]),
        "median_agent_builds": median([b.get("builds") for b in blog]),
        "median_failed_builds_before_first_success": median([b.get("failed_builds_before_first_success") for b in blog]),
        "median_failed_builds": median([b.get("builds_failed") for b in blog]),
        "median_seconds_to_first_green": median([b.get("seconds_to_first_green") for b in blog]),
        "total_failed_builds": sum(b.get("builds_failed") or 0 for b in blog),
        "total_failed_test_runs": sum(b.get("test_runs_failed") or 0 for b in blog),
        "median_agent_build_wait_s": median([b.get("build_seconds_total") for b in blog]),
        "median_loc": median([x.get("static", {}).get("loc") for x in g]),
        "median_unsafe_blocks": median([x.get("static", {}).get("unsafe_blocks") for x in g]),
        "agent_errors": sum(1 for a in agent if not a.get("ok")),
        "contaminated_trials": sum(1 for a in agent if a.get("contamination")),
    }
    if name == "followup":
        regress = []
        for _, p in rows:
            init = (p["grade"].get("suites") or {}).get("initial") or {}
            if init.get("total"):
                regress.append(init.get("passed", 0) < init.get("total", 0))
        m["trials_with_regressions"] = sum(regress)
        m["median_lines_changed"] = median([(p.get("diff") or {}).get("lines_added", 0) + (p.get("diff") or {}).get("lines_removed", 0)
                                            for _, p in rows])
        m["started_from_reference"] = sum(1 for _, p in rows if p.get("base") == "reference")
    return m


def perf_metrics(trials: list[dict]) -> dict:
    """Speed vs the C reference, over trials whose solution passes every hidden test."""
    speedups = []
    for t in trials:
        p = _phase(t, "initial")
        b = t.get("bench") or {}
        if p and p["grade"]["all_pass"] and b.get("geomean_speedup_vs_c_ref"):
            speedups.append(b["geomean_speedup_vs_c_ref"])
    return {
        "n": len(speedups),
        "geomean_speedup_vs_c_ref": geomean(speedups),
        "min": min(speedups) if speedups else None,
        "max": max(speedups) if speedups else None,
    }


def summarize(run_dir: Path) -> dict:
    trials = load_trials(run_dir)
    run_meta = json.loads((run_dir / "run.json").read_text()) if (run_dir / "run.json").exists() else {}
    by_lang: dict[str, list] = defaultdict(list)
    by_task_lang: dict[tuple, list] = defaultdict(list)
    for t in trials:
        by_lang[t["lang"]].append(t)
        by_task_lang[(t["task"], t["lang"])].append(t)
    summary = {
        "run": run_meta,
        "languages": {
            lang: {"initial": phase_metrics(ts, "initial"), "followup": phase_metrics(ts, "followup"),
                   "perf": perf_metrics(ts), "harness_errors": sum(1 for t in ts if t.get("harness_error"))}
            for lang, ts in sorted(by_lang.items())
        },
        "tasks": {
            f"{task}/{lang}": {"initial": phase_metrics(ts, "initial"), "followup": phase_metrics(ts, "followup"),
                               "perf": perf_metrics(ts)}
            for (task, lang), ts in sorted(by_task_lang.items())
        },
        "head_to_head": head_to_head(by_task_lang),
    }
    return summary


def head_to_head(by_task_lang: dict) -> dict:
    """Per task: bedrock against each other language (solve rate, cost, speed)."""
    tasks = sorted({k[0] for k in by_task_lang})
    langs = sorted({k[1] for k in by_task_lang})
    if "bedrock" not in langs:
        return {}
    out = {}
    for other in (l for l in langs if l != "bedrock"):
        rows = []
        for task in tasks:
            a, b = by_task_lang.get((task, "bedrock")), by_task_lang.get((task, other))
            if not a or not b:
                continue
            ma, mb = phase_metrics(a, "initial"), phase_metrics(b, "initial")
            pa, pb = perf_metrics(a), perf_metrics(b)
            rows.append({
                "task": task,
                "solve_rate": [ma["solve_rate"], mb["solve_rate"]],
                "median_cost_usd": [ma["median_cost_usd"], mb["median_cost_usd"]],
                "median_agent_seconds": [ma["median_agent_seconds"], mb["median_agent_seconds"]],
                "speed_vs_c_ref": [pa["geomean_speedup_vs_c_ref"], pb["geomean_speedup_vs_c_ref"]],
            })
        out[f"bedrock_vs_{other}"] = rows
    return out


# ---------------------------------------------------------------------------
# Markdown
# ---------------------------------------------------------------------------


def _f(x, fmt="{:.2f}", none="–"):
    if x is None:
        return none
    try:
        return fmt.format(x)
    except (ValueError, TypeError):
        return str(x)


def _pct(x):
    return _f(x, "{:.0%}") if x is not None else "–"


def _rate(m):
    if not m.get("n"):
        return "–"
    ci = m.get("solve_rate_ci95")
    ci_s = f" [{ci[0]:.0%}–{ci[1]:.0%}]" if ci else ""
    return f"{m['solved']}/{m['n']} ({m['solve_rate']:.0%}){ci_s}"


def render_markdown(summary: dict) -> str:
    run = summary.get("run", {})
    cfg = run.get("config", {})
    langs = summary["languages"]
    L = list(langs)
    out = [f"# lang-maker LLM eval: `{run.get('run_id', '?')}`", ""]
    out.append(f"Agent `{cfg.get('agent')}`, model `{cfg.get('model') or 'default'}`, effort "
               f"`{cfg.get('effort') or 'default'}`, {cfg.get('trials')} trial(s) per task and language, "
               f"budget ${cfg.get('max_budget_usd')} and {cfg.get('timeout_s')} s per phase. "
               f"Bedrock docs: `{run.get('bedrock_docs')}`.")
    out.append("")
    for lang, v in run.get("toolchains", {}).items():
        out.append(f"- {lang}: {v}")
    out.append("")

    def table(title, rows, phase="initial"):
        out.append(f"## {title}")
        out.append("")
        out.append("| metric | " + " | ".join(L) + " |")
        out.append("|---|" + "---|" * len(L))
        for label, fn in rows:
            out.append(f"| {label} | " + " | ".join(fn(langs[l]) for l in L) + " |")
        out.append("")

    I = lambda k, f=_f: (lambda v: f(v["initial"].get(k)))  # noqa: E731
    F = lambda k, f=_f: (lambda v: f(v["followup"].get(k)))  # noqa: E731
    table("Can it do it? Is it correct?", [
        ("solved (all hidden tests pass) [95% CI]", lambda v: _rate(v["initial"])),
        ("final code builds", I("build_rate", _pct)),
        ("mean hidden-test pass rate", I("mean_pass_rate", _pct)),
        ("trials with out-of-bounds faults", I("trials_with_memory_faults", lambda x: _f(x, "{}"))),
        ("trials with sanitizer errors", I("trials_with_sanitizer_errors", lambda x: _f(x, "{}"))),
        ("trials with leaks", I("trials_with_leaks", lambda x: _f(x, "{}"))),
        ("trials with data races (ThreadSanitizer; checked trials)", lambda v: (
            f"{v['initial'].get('trials_with_data_races', 0)} ({v['initial'].get('trials_race_checked', 0)})")),
        ("trials with hangs", I("trials_with_timeouts", lambda x: _f(x, "{}"))),
    ])
    table("Is it fast?", [
        ("speed vs optimized C reference (geomean, >1 = faster)", lambda v: _f(v["perf"].get("geomean_speedup_vs_c_ref"), "{:.2f}x")),
        ("range over solved trials", lambda v: f"{_f(v['perf'].get('min'), '{:.2f}')}–{_f(v['perf'].get('max'), '{:.2f}')}"),
        ("solved trials benchmarked", lambda v: _f(v["perf"].get("n"), "{}")),
    ])
    table("Is it fast to compile?", [
        ("cold build of final solution (median s)", I("median_cold_build_s")),
        ("rebuild after a one-line edit (median s)", I("median_incremental_build_s")),
        ("agent's total wait on ./build.sh (median s)", I("median_agent_build_wait_s", lambda x: _f(x, "{:.1f}"))),
    ])
    table("What did it cost the agent?", [
        ("turns (median)", I("median_turns", lambda x: _f(x, "{:.0f}"))),
        ("cost USD (median / total)", lambda v: f"{_f(v['initial'].get('median_cost_usd'))} / {_f(v['initial'].get('total_cost_usd'))}"),
        ("wall time s (median)", I("median_agent_seconds", lambda x: _f(x, "{:.0f}"))),
        ("time to first passing ./test.sh, s (median)", I("median_seconds_to_first_green", lambda x: _f(x, "{:.0f}"))),
        ("output tokens (median)", I("median_output_tokens", lambda x: _f(x, "{:.0f}"))),
        ("./build.sh calls (median)", I("median_agent_builds", lambda x: _f(x, "{:.0f}"))),
        ("failed ./build.sh calls (median / total)", lambda v: f"{_f(v['initial'].get('median_failed_builds'), '{:.0f}')} / {_f(v['initial'].get('total_failed_builds'), '{}')}"),
        ("failed ./test.sh runs (total)", I("total_failed_test_runs", lambda x: _f(x, "{}"))),
        ("lines of code (median)", I("median_loc", lambda x: _f(x, "{:.0f}"))),
        ("unsafe blocks (median)", I("median_unsafe_blocks", lambda x: _f(x, "{:.0f}", "n/a"))),
        ("agent errors / contaminated trials", lambda v: f"{v['initial'].get('agent_errors', 0)} / {v['initial'].get('contaminated_trials', 0)}"),
    ])
    if any(v["followup"].get("n") for v in langs.values()):
        table("Is it maintainable? (follow-up change request)", [
            ("solved: new + old hidden tests [95% CI]", lambda v: _rate(v["followup"])),
            ("trials that broke existing behaviour", F("trials_with_regressions", lambda x: _f(x, "{}"))),
            ("lines changed (median)", F("median_lines_changed", lambda x: _f(x, "{:.0f}"))),
            ("turns (median)", F("median_turns", lambda x: _f(x, "{:.0f}"))),
            ("cost USD (median)", F("median_cost_usd")),
            ("wall time s (median)", F("median_agent_seconds", lambda x: _f(x, "{:.0f}"))),
            ("time to first passing ./test.sh, s (median)", F("median_seconds_to_first_green", lambda x: _f(x, "{:.0f}"))),
            ("output tokens (median)", F("median_output_tokens", lambda x: _f(x, "{:.0f}"))),
            ("failed ./build.sh calls (median / total)", lambda v: f"{_f(v['followup'].get('median_failed_builds'), '{:.0f}')} / {_f(v['followup'].get('total_failed_builds'), '{}')}"),
            ("failed ./test.sh runs (total)", F("total_failed_test_runs", lambda x: _f(x, "{}"))),
            ("started from the reference solution", F("started_from_reference", lambda x: _f(x, "{}"))),
        ])

    out.append("## Per task")
    out.append("")
    out.append("| task | lang | solved | pass rate | speed vs C ref | cold build s | turns | agent s | cost $ | follow-up solved | follow-up agent s |")
    out.append("|---|---|---|---|---|---|---|---|---|---|---|")
    for key, v in summary["tasks"].items():
        task, lang = key.split("/", 1)
        i, f, p = v["initial"], v["followup"], v["perf"]
        out.append(f"| {task} | {lang} | {_rate(i)} | {_pct(i.get('mean_pass_rate'))} | "
                   f"{_f(p.get('geomean_speedup_vs_c_ref'), '{:.2f}x')} | {_f(i.get('median_cold_build_s'))} | "
                   f"{_f(i.get('median_turns'), '{:.0f}')} | {_f(i.get('median_agent_seconds'), '{:.0f}')} | "
                   f"{_f(i.get('median_cost_usd'))} | {_rate(f) if f.get('n') else '–'} | "
                   f"{_f(f.get('median_agent_seconds'), '{:.0f}') if f.get('n') else '–'} |")
    out.append("")
    for name, rows in summary.get("head_to_head", {}).items():
        if not rows:
            continue
        other = name.split("_vs_", 1)[1]
        out.append(f"## Bedrock vs {other}, task by task")
        out.append("")
        out.append(f"| task | solve rate bedrock / {other} | median cost $ bedrock / {other} | "
                   f"median agent s bedrock / {other} | speed vs C ref bedrock / {other} |")
        out.append("|---|---|---|---|---|")
        tally = {"solve": [0, 0, 0], "speed": [0, 0, 0], "time": [0, 0, 0]}  # bedrock better, tie, worse

        def score(key, a, b, higher_better=True):
            if a is None or b is None:
                return
            tol = {"speed": 0.05, "time": 0.10}.get(key)
            if abs(a - b) < 1e-9 or (tol is not None and b and abs(a / b - 1) < tol):
                tally[key][1] += 1
            elif (a > b) == higher_better:
                tally[key][0] += 1
            else:
                tally[key][2] += 1

        for r in rows:
            (sa, sb), (ca, cb), (pa, pb) = r["solve_rate"], r["median_cost_usd"], r["speed_vs_c_ref"]
            ta, tb = r.get("median_agent_seconds") or (None, None)
            score("solve", sa, sb)
            score("speed", pa, pb)
            score("time", ta, tb, higher_better=False)
            out.append(f"| {r['task']} | {_pct(sa)} / {_pct(sb)} | {_f(ca)} / {_f(cb)} | "
                       f"{_f(ta, '{:.0f}')} / {_f(tb, '{:.0f}')} | {_f(pa, '{:.2f}x')} / {_f(pb, '{:.2f}x')} |")
        out.append("")
        out.append(f"Tasks where bedrock is better / tied / worse: solve rate {'/'.join(map(str, tally['solve']))}; "
                   f"agent time {'/'.join(map(str, tally['time']))} (within 10% counts as tied); "
                   f"speed {'/'.join(map(str, tally['speed']))} (within 5% counts as tied).")
        out.append("")
    out.append("Notes: speed is measured only for solved trials, against the task's optimized C reference "
               "built with `clang -O3` and run interleaved on the same machine. Sanitizer runs instrument the "
               "solution for C and bedrock; Rust solutions are run uninstrumented under an instrumented harness. "
               "Bedrock agents also receive language documentation (other languages are known to the model); "
               "that asymmetry is part of what is measured.")
    return "\n".join(out) + "\n"


def write_report(run_dir: Path) -> tuple[Path, Path]:
    summary = summarize(run_dir)
    dump_json(run_dir / "summary.json", summary)
    md = run_dir / "report.md"
    md.write_text(render_markdown(summary))
    return run_dir / "summary.json", md
