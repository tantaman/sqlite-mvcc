#!/usr/bin/env python3
"""lang-maker LLM eval: how well does a coding agent write programs in #lang bedrock,
compared with the same tasks in C and Rust?

  python3 eval/run.py list
  python3 eval/run.py validate                       # reference + noop agents, no model calls
  python3 eval/run.py run --agent claude-code --langs bedrock,c,rust --trials 3
  python3 eval/run.py report eval/results/<run-id>
  python3 eval/run.py regrade eval/results/<run-id>  # re-grade stored solutions

See eval/README.md.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import tempfile
import time
from pathlib import Path

EVAL_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(EVAL_ROOT))

from lmeval import grade as G  # noqa: E402
from lmeval import report as R  # noqa: E402
from lmeval import tasks as T  # noqa: E402
from lmeval.langs import LANGUAGES, Context, get_language  # noqa: E402
from lmeval.runner import RunConfig, Runner, log  # noqa: E402
from lmeval.util import dump_json  # noqa: E402

REPO_ROOT = EVAL_ROOT.parent
DEFAULT_WORK = Path(os.environ.get("LMEVAL_WORK", Path(tempfile.gettempdir()) / "lmeval-work"))


def make_ctx(args) -> Context:
    return Context(repo_root=REPO_ROOT, eval_root=EVAL_ROOT, work_root=Path(args.work_root).resolve(),
                   harness_dir=EVAL_ROOT / "harness", bedrock_docs=getattr(args, "bedrock_docs", "full"))


def csv(s: str | None) -> list[str] | None:
    return [x.strip() for x in s.split(",") if x.strip()] if s else None


def grade_cfg(args) -> dict:
    return {"build_reps": args.build_reps, "test_timeout": args.test_timeout,
            "sanitizers": not args.no_sanitizers, "bench_rounds": args.bench_rounds,
            "keep_grading_dirs": args.keep_grading_dirs}


def cmd_list(args):
    for t in T.load_tasks(EVAL_ROOT / "tasks"):
        fns = ", ".join(f.name for f in t.phases[0].functions)
        fu = t.phase("followup")
        added = [f.name for f in fu.functions[len(t.phases[0].functions):]] if fu else []
        extra = (f"; follow-up adds {', '.join(added)}" if added else "; follow-up changes behaviour") if fu else ""
        sols = sorted(p.name for p in (t.dir / "solutions").iterdir()) if (t.dir / "solutions").is_dir() else []
        print(f"{t.id:16} {t.difficulty:7} {fns}{extra}  [reference solutions: {', '.join(sols)}]")


def cmd_run(args):
    run_id = args.run_id or time.strftime("%Y%m%d-%H%M%S") + f"-{args.agent}"
    cfg = RunConfig(
        run_id=run_id, tasks=csv(args.tasks), langs=csv(args.langs) or list(LANGUAGES), agent=args.agent,
        trials=args.trials, jobs=args.jobs, model=args.model, effort=args.effort,
        max_budget_usd=args.max_budget_usd, max_turns=args.max_turns, timeout_s=args.timeout,
        followup=not args.no_followup, followup_base=args.followup_base, bench=not args.no_bench,
        grade=grade_cfg(args),
    )
    runner = Runner(make_ctx(args), cfg, Path(args.results))
    runner.run()
    js, md = R.write_report(runner.results)
    log(f"wrote {md}")
    print(md.read_text())


def cmd_validate(args):
    """Runs the reference and noop agents everywhere and checks the graders agree."""
    langs = csv(args.langs) or list(LANGUAGES)
    tasks = csv(args.tasks)
    ok = True
    stamp = time.strftime("%Y%m%d-%H%M%S")
    for agent in ("reference", "noop"):
        cfg = RunConfig(run_id=f"validate-{stamp}-{agent}", tasks=tasks, langs=langs, agent=agent, trials=1,
                        jobs=args.jobs, bench=(agent == "reference" and not args.no_bench), grade=grade_cfg(args))
        runner = Runner(make_ctx(args), cfg, Path(args.results))
        trials = runner.run()
        R.write_report(runner.results)
        for t in trials:
            for pname, ph in (t.get("phases") or {}).items():
                g = ph["grade"]
                where = f"{t['task']}/{t['lang']}/{pname}"
                if agent == "reference":
                    good = g["all_pass"] and g.get("memory_clean", True)
                    if not good:
                        ok = False
                        bad = {k: v for k, v in g.get("status_counts", {}).items() if k != "pass"}
                        print(f"FAIL reference {where}: build={g['build_ok']} tests={g['tests_passed']}/{g['tests_total']} "
                              f"{bad} sanitizer={g.get('sanitizer_errors')} leaks={g.get('leaks')}\n{g.get('build_log_tail') or ''}")
                    else:
                        print(f"ok   reference {where}: {g['tests_passed']}/{g['tests_total']} "
                              f"cold build {g['cold_build_seconds']:.2f}s")
                else:
                    # The stub must build, and must fail the suite for this phase's new functionality.
                    suite = g.get("suites", {}).get(pname) or {}
                    if pname == "initial" and not g["build_ok"]:
                        ok = False
                        print(f"FAIL noop {where}: the generated stub does not build\n{g.get('build_log_tail') or ''}")
                    elif g["build_ok"] and suite.get("total") and suite.get("passed") == suite.get("total"):
                        ok = False
                        print(f"FAIL noop {where}: the stub passes every hidden test")
                    else:
                        print(f"ok   noop {where}: stub passes {suite.get('passed', 0)}/{suite.get('total', 0)}")
            if t.get("harness_error"):
                ok = False
                print(f"FAIL {agent} {t['task']}/{t['lang']}: harness error\n{t['harness_error']}")
            b = t.get("bench")
            if agent == "reference" and b:
                if b.get("error") or not b.get("all_valid"):
                    ok = False
                    print(f"FAIL bench {t['task']}/{t['lang']}: {b.get('error') or b.get('errors')}")
                else:
                    print(f"ok   bench {t['task']}/{t['lang']}: {b['geomean_speedup_vs_c_ref']:.2f}x vs C reference")
    print("validation", "PASSED" if ok else "FAILED")
    sys.exit(0 if ok else 1)


def cmd_report(args):
    js, md = R.write_report(Path(args.run_dir))
    print(md.read_text())


def cmd_regrade(args):
    """Re-grades the stored solutions of a run (after changing tests or the toolchain)."""
    run_dir = Path(args.run_dir)
    ctx = make_ctx(args)
    meta = json.loads((run_dir / "run.json").read_text())
    tasks = {t.id: t for t in T.load_tasks(EVAL_ROOT / "tasks")}
    scratch = ctx.work_root / "scratch" / f"regrade-{meta['run_id']}"
    scratch.mkdir(parents=True, exist_ok=True)
    langs_needed = set()
    for tf in sorted(run_dir.glob("*/*/t*/trial.json")):
        langs_needed.add(json.loads(tf.read_text())["lang"])
    for name in langs_needed:
        get_language(name).prepare_toolchain(ctx)
    from lmeval.runner import summarize_grade

    for tf in sorted(run_dir.glob("*/*/t*/trial.json")):
        trial = json.loads(tf.read_text())
        task, lang = tasks[trial["task"]], get_language(trial["lang"])
        for pname, ph in trial.get("phases", {}).items():
            src = tf.parent / pname / "src"
            phase = task.phase(pname)
            if not src.is_dir() or phase is None:
                continue
            g = G.grade_functional(task, phase, lang, src, ctx, grade_cfg(args), scratch)
            dump_json(tf.parent / pname / "grade.json", g)
            ph["grade"] = summarize_grade(g)
            log(f"[{task.id}/{lang.name}/{pname}] {ph['grade']['tests_passed']}/{ph['grade']['tests_total']}")
        if not args.no_bench and trial.get("phases", {}).get("initial", {}).get("grade", {}).get("build_ok"):
            trial["bench"] = G.bench(task, lang, tf.parent / "initial" / "src", ctx, grade_cfg(args), scratch)
        dump_json(tf, trial)
    js, md = R.write_report(run_dir)
    print(md.read_text())


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--work-root", default=str(DEFAULT_WORK),
                    help="where toolchain snapshots and agent workspaces go; must be outside the repo")
    ap.add_argument("--results", default=str(EVAL_ROOT / "results"))
    sub = ap.add_subparsers(dest="cmd", required=True)

    def grading_flags(p):
        p.add_argument("--build-reps", type=int, default=3, help="clean builds timed per solution")
        p.add_argument("--test-timeout", type=float, default=20, help="seconds per hidden test")
        p.add_argument("--bench-rounds", type=int, default=3)
        p.add_argument("--no-sanitizers", action="store_true")
        p.add_argument("--no-bench", action="store_true")
        p.add_argument("--keep-grading-dirs", action="store_true")
        p.add_argument("--bedrock-docs", choices=["full", "guide", "none"], default="full",
                       help="docs placed in bedrock workspaces (an ablation knob)")
        p.add_argument("--jobs", type=int, default=1, help="trials run in parallel")

    p = sub.add_parser("list", help="list tasks")
    p.set_defaults(fn=cmd_list)

    p = sub.add_parser("run", help="run an agent on tasks and grade it")
    p.add_argument("--agent", default="claude-code", choices=["claude-code", "external", "reference", "noop"])
    p.add_argument("--tasks", help="comma-separated task ids (default: all)")
    p.add_argument("--langs", default="bedrock,c,rust")
    p.add_argument("--trials", type=int, default=3)
    p.add_argument("--model", default="opus")
    p.add_argument("--effort", default=None, help="low|medium|high|xhigh|max (default: the CLI's)")
    p.add_argument("--max-budget-usd", type=float, default=10.0, help="per phase")
    p.add_argument("--max-turns", type=int, default=None)
    p.add_argument("--timeout", type=float, default=3600, help="wall-clock seconds per phase")
    p.add_argument("--no-followup", action="store_true")
    p.add_argument("--followup-base", choices=["own", "reference"], default="own",
                   help="start the change request from the agent's code or the reference solution")
    p.add_argument("--run-id")
    grading_flags(p)
    p.set_defaults(fn=cmd_run)

    p = sub.add_parser("validate", help="check tasks and graders with the reference and noop agents")
    p.add_argument("--tasks")
    p.add_argument("--langs", default="bedrock,c,rust")
    grading_flags(p)
    p.set_defaults(fn=cmd_validate)

    p = sub.add_parser("report", help="(re)write report.md and summary.json for a run")
    p.add_argument("run_dir")
    p.set_defaults(fn=cmd_report)

    p = sub.add_parser("regrade", help="re-grade a run's stored solutions")
    p.add_argument("run_dir")
    grading_flags(p)
    p.set_defaults(fn=cmd_regrade)

    args = ap.parse_args()
    args.fn(args)


if __name__ == "__main__":
    main()
