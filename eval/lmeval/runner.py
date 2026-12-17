"""Runs trials: (task x language x trial) -> agent -> grade -> follow-up -> bench.

Layout of a run:

  eval/results/<run-id>/
    run.json                       configuration, toolchain versions, docs hash
    <task>/<lang>/t<k>/
      trial.json                   every metric for this trial (both phases + bench)
      initial/transcript.jsonl     the agent's full transcript (claude-code agent)
      initial/src/                 the solution as the agent left it
      initial/grade.json           detailed grading output
      followup/...                 the same for the change request
  <work-root>/runs/<run-id>/...    the agent workspaces (outside the repo, on purpose)
"""

from __future__ import annotations

import difflib
import hashlib
import json
import threading
import time
import traceback
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from pathlib import Path

from . import grade as G
from . import tasks as T
from .agents import RunSpec, get_agent
from .langs import Context, Language, get_language
from .util import copy_tree, dump_json, rm_rf
from .workspace import followup_prompt, initial_prompt, install_solution, prepare_workspace


@dataclass
class RunConfig:
    run_id: str
    tasks: list[str] | None
    langs: list[str]
    agent: str = "reference"
    trials: int = 1
    jobs: int = 1
    model: str | None = None
    effort: str | None = None
    max_budget_usd: float | None = 10.0
    max_turns: int | None = None
    timeout_s: float = 3600
    followup: bool = True
    followup_base: str = "own"  # own | reference
    bench: bool = True
    grade: dict = field(default_factory=lambda: {"build_reps": 3, "test_timeout": 20, "sanitizers": True,
                                                  "bench_rounds": 3})


_print_lock = threading.Lock()


def log(msg: str) -> None:
    with _print_lock:
        print(time.strftime("%H:%M:%S"), msg, flush=True)


def analyse_build_log(path: Path, started: float | None = None) -> dict:
    """Summarises the agent's own ./build.sh and ./test.sh calls. With the agent's start time
    (epoch seconds) it also gives how long the agent took to get its first passing ./test.sh."""
    builds, tests = [], []
    if path.exists():
        for line in path.read_text().splitlines():
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            (builds if ev.get("kind") == "build" else tests).append(ev)
    first_ok = next((i for i, b in enumerate(builds) if b.get("rc") == 0), None)
    first_green = next((i for i, t in enumerate(tests) if t.get("rc") == 0), None)
    return {
        "builds": len(builds),
        "builds_failed": sum(1 for b in builds if b.get("rc") != 0),
        "failed_builds_before_first_success": first_ok if first_ok is not None else len(builds),
        "build_seconds_total": round(sum(b.get("ms", 0) for b in builds) / 1000, 2),
        "build_seconds_median": (sorted(b.get("ms", 0) for b in builds)[len(builds) // 2] / 1000) if builds else None,
        "test_runs": len(tests),
        "test_runs_failed": sum(1 for t in tests if t.get("rc") != 0),
        "test_runs_before_first_green": first_green if first_green is not None else len(tests),
        "seconds_to_first_green": (round(tests[first_green]["t"] - started)
                                   if started and first_green is not None and tests[first_green].get("t") else None),
    }


def diff_stats(before: Path, after: Path, lang: Language) -> dict:
    def files(root: Path) -> dict[str, list[str]]:
        if not root.is_dir():
            return {}
        return {str(p.relative_to(root)): p.read_text(errors="replace").splitlines()
                for p in lang.source_files(root)}

    a, b = files(before), files(after)
    added = removed = 0
    changed = 0
    for name in sorted(set(a) | set(b)):
        la, lb = a.get(name, []), b.get(name, [])
        if la == lb:
            continue
        changed += 1
        for line in difflib.unified_diff(la, lb, lineterm="", n=0):
            if line.startswith("+") and not line.startswith("+++"):
                added += 1
            elif line.startswith("-") and not line.startswith("---"):
                removed += 1
    return {"files_changed": changed, "lines_added": added, "lines_removed": removed}


class Runner:
    def __init__(self, ctx: Context, cfg: RunConfig, results_root: Path):
        self.ctx = ctx
        self.cfg = cfg
        self.results = results_root / cfg.run_id
        self.work = ctx.work_root / "runs" / cfg.run_id
        self.scratch = ctx.work_root / "scratch" / cfg.run_id
        self.agent = get_agent(cfg.agent)
        self.tasks = T.load_tasks(ctx.eval_root / "tasks", cfg.tasks)
        self.langs = [get_language(n) for n in cfg.langs]

    # ------------------------------------------------------------------
    def setup(self) -> dict:
        repo = self.ctx.repo_root.resolve()
        if repo in self.ctx.work_root.resolve().parents or self.ctx.work_root.resolve() == repo:
            raise SystemExit("--work-root must be outside the repository, so agents cannot read the graders")
        self.results.mkdir(parents=True, exist_ok=True)
        self.scratch.mkdir(parents=True, exist_ok=True)
        versions = {}
        for lang in self.langs:
            ok, why = lang.available(self.ctx)
            if not ok:
                raise SystemExit(f"{lang.name}: toolchain not available ({why})")
            log(f"preparing {lang.name} toolchain")
            lang.prepare_toolchain(self.ctx)
            versions[lang.name] = lang.toolchain_version(self.ctx)
        guide = self.ctx.eval_root / "lang-guides" / "bedrock.md"
        meta = {
            "run_id": self.cfg.run_id,
            "config": self.cfg.__dict__,
            "toolchains": versions,
            "bedrock_docs": self.ctx.bedrock_docs,
            "bedrock_guide_sha256": hashlib.sha256(guide.read_bytes()).hexdigest() if guide.exists() else None,
            "tasks": [{"id": t.id, "difficulty": t.difficulty, "phases": [p.name for p in t.phases]} for t in self.tasks],
            "started": time.strftime("%Y-%m-%dT%H:%M:%S"),
        }
        dump_json(self.results / "run.json", meta)
        return meta

    def trial_keys(self):
        for task in self.tasks:
            for lang in self.langs:
                for k in range(self.cfg.trials):
                    yield task, lang, k

    # ------------------------------------------------------------------
    def run_phase(self, task: T.Task, phase: T.Phase, lang: Language, ws: Path, logs: Path,
                  out: Path, prompt: str) -> dict:
        build_log = logs / f"build-log-{phase.name}.jsonl"
        rm_rf(build_log)
        sol_dir = phase.dir / "solutions" / lang.name
        spec = RunSpec(
            prompt=prompt, workspace=ws, env=lang.env(self.ctx), log_dir=out, solution_dir=sol_dir,
            forbidden=[str(self.ctx.repo_root), "hidden_test", "/eval/tasks/"],
            model=self.cfg.model, effort=self.cfg.effort, max_budget_usd=self.cfg.max_budget_usd,
            max_turns=self.cfg.max_turns, timeout_s=self.cfg.timeout_s,
        )
        t_start = time.time()
        agent_res = self.agent.run(spec)
        rm_rf(out / "src")
        copy_tree(ws / "src", out / "src", ignore=["compiled", ".bedrock-proof-cache.rktd", "*.o", "*.a"])
        g = G.grade_functional(task, phase, lang, ws / "src", self.ctx, self.cfg.grade, self.scratch)
        dump_json(out / "grade.json", g)
        started = agent_res.started or t_start
        return {"agent": agent_res.to_dict(), "agent_build_log": analyse_build_log(build_log, started),
                "grade": summarize_grade(g)}

    def run_trial(self, task: T.Task, lang: Language, k: int) -> dict:
        tdir = self.results / task.id / lang.name / f"t{k}"
        wdir = self.work / task.id / lang.name / f"t{k}"
        rm_rf(wdir)
        logs = wdir / "logs"
        logs.mkdir(parents=True)
        trial: dict = {"task": task.id, "lang": lang.name, "trial": k, "agent": self.cfg.agent,
                       "difficulty": task.difficulty, "phases": {}}
        initial = task.phases[0]
        ws = wdir / "ws"
        prepare_workspace(ws, task, initial, lang, self.ctx, logs / "build-log-initial.jsonl")
        log(f"[{task.id}/{lang.name}/t{k}] initial: running {self.cfg.agent}")
        trial["phases"]["initial"] = self.run_phase(task, initial, lang, ws, logs, tdir / "initial",
                                                    initial_prompt(task, lang))
        g = trial["phases"]["initial"]["grade"]
        log(f"[{task.id}/{lang.name}/t{k}] initial: build={'ok' if g['build_ok'] else 'FAIL'} "
            f"tests={g['tests_passed']}/{g['tests_total']}")

        fu = task.phase("followup")
        if self.cfg.followup and fu is not None:
            ws2 = wdir / "ws-followup"
            rm_rf(ws2)
            base = "own"
            if self.cfg.followup_base == "reference" or not g["build_ok"]:
                ref = task.dir / "solutions" / lang.name
                if ref.is_dir():
                    base = "reference"
            copy_tree(ws, ws2, ignore=["compiled", ".bedrock-proof-cache.rktd", "out"])
            if base == "reference":
                install_solution(ws2, task.dir / "solutions" / lang.name)
            before = wdir / "followup-base-src"
            rm_rf(before)
            copy_tree(ws2 / "src", before)
            prepare_workspace(ws2, task, fu, lang, self.ctx, logs / "build-log-followup.jsonl", keep_src=True)
            log(f"[{task.id}/{lang.name}/t{k}] followup (from {base}): running {self.cfg.agent}")
            ph = self.run_phase(task, fu, lang, ws2, logs, tdir / "followup", followup_prompt(task, lang))
            ph["base"] = base
            ph["diff"] = diff_stats(before, ws2 / "src", lang)
            trial["phases"]["followup"] = ph
            g2 = ph["grade"]
            log(f"[{task.id}/{lang.name}/t{k}] followup: build={'ok' if g2['build_ok'] else 'FAIL'} "
                f"tests={g2['tests_passed']}/{g2['tests_total']}")
        dump_json(tdir / "trial.json", trial)
        return trial

    # ------------------------------------------------------------------
    def bench_pass(self, trials: list[dict]) -> None:
        """Serial benchmark pass, after every agent has finished, to keep timings quiet."""
        tasks = {t.id: t for t in self.tasks}
        for trial in trials:
            ph = trial["phases"].get("initial")
            if not ph or not ph["grade"]["build_ok"]:
                continue
            task, lang = tasks[trial["task"]], get_language(trial["lang"])
            src = self.results / trial["task"] / trial["lang"] / f"t{trial['trial']}" / "initial" / "src"
            log(f"[{task.id}/{lang.name}/t{trial['trial']}] bench")
            b = G.bench(task, lang, src, self.ctx, self.cfg.grade, self.scratch)
            trial["bench"] = b
            dump_json(self.results / trial["task"] / trial["lang"] / f"t{trial['trial']}" / "trial.json", trial)

    def run(self) -> list[dict]:
        self.setup()
        keys = list(self.trial_keys())
        trials: list[dict] = []
        with ThreadPoolExecutor(max_workers=max(1, self.cfg.jobs)) as pool:
            futs = {pool.submit(self.run_trial, *k): k for k in keys}
            for fut in as_completed(futs):
                task, lang, k = futs[fut]
                try:
                    trials.append(fut.result())
                except Exception:  # keep the run going; record the failure
                    tb = traceback.format_exc()
                    log(f"[{task.id}/{lang.name}/t{k}] harness error:\n{tb}")
                    t = {"task": task.id, "lang": lang.name, "trial": k, "harness_error": tb, "phases": {}}
                    dump_json(self.results / task.id / lang.name / f"t{k}" / "trial.json", t)
                    trials.append(t)
        if self.cfg.bench:
            self.bench_pass(trials)
        return trials


def summarize_grade(g: dict) -> dict:
    """The compact per-phase numbers that go into trial.json (details stay in grade.json)."""
    tests = g.get("tests", {})
    build = g.get("build", {})
    ms = g.get("memory_safety", {})
    return {
        "build_ok": build.get("ok", False),
        "cold_build_seconds": build.get("cold_seconds"),
        "incremental_build_seconds": build.get("incremental_seconds"),
        "build_log_tail": None if build.get("ok") else (build.get("log") or "")[-2000:],
        "tests_total": tests.get("total", 0),
        "tests_passed": tests.get("passed", 0),
        "pass_rate": tests.get("pass_rate", 0.0),
        "all_pass": g.get("all_pass", False),
        "suites": {k: {"total": v.get("total"), "passed": v.get("passed"), "counts": v.get("counts")}
                   for k, v in tests.get("suites", {}).items()},
        "status_counts": tests.get("counts", {}),
        "guard_page_faults": ms.get("guard_page_faults"),
        "sanitizer_errors": ms.get("sanitizer_errors"),
        "leaks": ms.get("leaks"),
        "data_races": ms.get("data_races"),
        "race_checked": ms.get("race_checked"),
        "memory_clean": ms.get("clean"),
        "static": g.get("static", {}),
        "audit_entries": build.get("audit_entries"),
    }
