#!/usr/bin/env python3
"""Paired A/B evaluation harness for Bedrock code-exploration commands.

Measures whether `bin/lang-maker def/refs/callers/callees/tree/outline/search/similar/graph`
improves localization cost, total tokens/cost, turns, and solve rate on real multi-file
maintenance tasks in this repository, compared against the exact same codebase with only
standard tools (`Read`, `Grep`, `Glob`, `Bash`).

Usage:
  python3 eval/explore_eval.py list
  python3 eval/explore_eval.py validate [--tasks ...]
  python3 eval/explore_eval.py run --agent claude-code --arms baseline,explore --trials 3
  python3 eval/explore_eval.py report eval/results/<run-id>
"""

from __future__ import annotations

import argparse
import concurrent.futures
import json
import os
import queue
import re
import shlex
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path

EVAL_ROOT = Path(__file__).resolve().parent
REPO_ROOT = EVAL_ROOT.parent
TASKS_ROOT = EVAL_ROOT / "explore_tasks"
sys.path.insert(0, str(EVAL_ROOT))

from lmeval.agents import AgentResult, ClaudeCodeAgent, RunSpec, get_agent  # noqa: E402
from lmeval.util import dump_json  # noqa: E402


class ExploreClaudeAgent(ClaudeCodeAgent):
    """Claude Code runner that loads ONLY project `CLAUDE.md` (`--setting-sources project`)
    without `--safe-mode` (which disables `CLAUDE.md`) and auto-locates `~/.local/bin/claude`."""

    def __init__(self, binary: str | None = None):
        cand = binary or os.environ.get("LMEVAL_CLAUDE") or shutil.which("claude")
        if not cand:
            local = Path.home() / ".local" / "bin" / "claude"
            if local.is_file():
                cand = str(local)
        super().__init__(binary=cand or "claude")

    def command(self, spec: RunSpec) -> list[str]:
        cmd = [
            self.binary, "-p", spec.prompt,
            "--output-format", "stream-json", "--verbose",
            "--permission-mode", "bypassPermissions",
            "--no-session-persistence",
            "--tools", self.TOOLS,
            "--setting-sources", "project",
            "--strict-mcp-config",
            "--disable-slash-commands",
        ]
        if spec.model:
            cmd += ["--model", spec.model]
        if spec.effort:
            cmd += ["--effort", spec.effort]
        if spec.max_budget_usd:
            cmd += ["--max-budget-usd", str(spec.max_budget_usd)]
        if spec.max_turns:
            cmd += ["--max-turns", str(spec.max_turns)]
        return cmd + self.extra_args

EXPLORE_SUBCMDS = (
    "def",
    "refs",
    "callers",
    "callees",
    "tree",
    "outline",
    "search",
    "similar",
    "graph",
    "verify-index",
)
ARMS = ("baseline", "explore")
DEFAULT_WORK = Path(os.environ.get("LMEVAL_WORK", Path(tempfile.gettempdir()) / "lmeval-explore"))


@dataclass
class ExploreTask:
    id: str
    title: str
    category: str
    difficulty: str
    source_commit: str
    code_files: list[str]
    test_files: list[str]
    grade_cmd: str
    dir: Path
    prompt: str


def load_tasks(names: list[str] | None = None) -> list[ExploreTask]:
    tasks: list[ExploreTask] = []
    if not TASKS_ROOT.is_dir():
        return tasks
    for d in sorted(TASKS_ROOT.iterdir()):
        if not d.is_dir() or not (d / "task.json").is_file():
            continue
        meta = json.loads((d / "task.json").read_text())
        t = ExploreTask(
            id=meta["id"],
            title=meta["title"],
            category=meta.get("category", ""),
            difficulty=meta.get("difficulty", ""),
            source_commit=meta.get("source_commit", ""),
            code_files=list(meta["code_files"]),
            test_files=list(meta["test_files"]),
            grade_cmd=meta["grade_cmd"],
            dir=d,
            prompt=(d / "prompt.md").read_text(),
        )
        if names is None or t.id in names:
            tasks.append(t)
    if names:
        missing = sorted(set(names) - {t.id for t in tasks})
        if missing:
            raise SystemExit(f"unknown task(s): {', '.join(missing)}")
    return tasks


def log(msg: str) -> None:
    ts = time.strftime("%H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)


def run_cmd(
    cmd: list[str] | str,
    cwd: Path,
    env: dict[str, str] | None = None,
    input_bytes: bytes | None = None,
    timeout: float | None = None,
    shell: bool = False,
) -> subprocess.CompletedProcess:
    return subprocess.run(
        cmd,
        cwd=cwd,
        env=env,
        input=input_bytes,
        capture_output=True,
        timeout=timeout,
        shell=shell,
    )


def _bedrockc_stale(bin_path: Path) -> bool:
    if not bin_path.is_file():
        return True
    bin_mtime = bin_path.stat().st_mtime
    cargo_toml = REPO_ROOT / "compiler" / "Cargo.toml"
    if cargo_toml.is_file() and cargo_toml.stat().st_mtime > bin_mtime:
        return True
    src_dir = REPO_ROOT / "compiler" / "src"
    return any(p.stat().st_mtime > bin_mtime for p in src_dir.rglob("*.rs"))


def ensure_toolchain(work_root: Path) -> tuple[Path, Path, Path]:
    """Snapshot release `bedrockc` and prepare shared build + proof caches outside workspaces."""
    src_bin = REPO_ROOT / "compiler" / "target" / "release" / "bedrockc"
    if _bedrockc_stale(src_bin):
        log("building release bedrockc...")
        r = run_cmd(
            ["cargo", "build", "--release", "--manifest-path", str(REPO_ROOT / "compiler" / "Cargo.toml")],
            cwd=REPO_ROOT,
        )
        if r.returncode != 0:
            raise SystemExit(f"failed to build bedrockc:\n{r.stderr.decode(errors='replace')}")
    tc_dir = work_root / "toolchain"
    tc_dir.mkdir(parents=True, exist_ok=True)
    snap_bin = tc_dir / "bedrockc"
    if not snap_bin.exists() or src_bin.stat().st_mtime > snap_bin.stat().st_mtime:
        shutil.copy2(src_bin, snap_bin)

    build_cache = work_root / "caches" / "build"
    proof_cache = work_root / "caches" / "proof"
    build_cache.mkdir(parents=True, exist_ok=True)
    if not proof_cache.exists():
        src_pc = REPO_ROOT / ".bedrock-proof-cache"
        if src_pc.is_dir():
            log("seeding shared proof cache from repo .bedrock-proof-cache...")
            shutil.copytree(src_pc, proof_cache)
        else:
            proof_cache.mkdir(parents=True, exist_ok=True)
    return snap_bin, build_cache, proof_cache


def strip_explore_from_claude_md(text: str) -> str:
    """Remove the explore-command guidance from CLAUDE.md for the baseline arm."""
    out = re.sub(
        r"## Ask the compiler before you read files\n.*?(?=\n## )",
        "",
        text,
        flags=re.DOTALL,
    )
    out = re.sub(
        r'bin/lang-maker search "([^"]+)" --from (\S+)\s+# Bedrock\n'
        r'node scripts/find-function\.mjs "[^"]+" --lang rust\s+# Rust',
        r'node scripts/find-function.mjs "\1" --from \2',
        out,
    )
    out = out.replace(
        " `bin/lang-maker similar <function>` also shows near copies of a Bedrock function.",
        "",
    )
    return re.sub(r"\n{3,}", "\n\n", out)


def strip_explore_from_readme(text: str) -> str:
    out = re.sub(
        r"### 5\. Explore Code .*?(?=\n### 6\. )",
        "",
        text,
        flags=re.DOTALL,
    )
    out = out.replace("code exploration (`src/explore/`), ", "")
    out = out.replace("compiler/exploration/codedb/test CLI", "compiler/codedb/test CLI")
    return out


def strip_explore_from_docs_readme(text: str) -> str:
    out = text.replace("code exploration commands (`lang-maker def`, `refs`, `tree`, `search`), ", "")
    out = out.replace(
        '`lang-maker search "<what it should do>"` (Bedrock) or `node scripts/find-function.mjs "<what it should do>" --lang rust`',
        '`node scripts/find-function.mjs "<what it should do>"`',
    )
    return out


def make_baseline_lang_maker(original: str) -> str:
    """Wrap bin/lang-maker in the baseline arm so explore subcommands are unavailable."""
    blocked = "|".join(EXPLORE_SUBCMDS)
    guard = f"""case "${{1:-}}" in
  {blocked})
    echo "bedrockc: unknown subcommand '$1'" >&2
    exit 1
    ;;
  -h|--help|help|"")
    ensure_bedrockc
    "$BEDROCKC" --help | awk '/^Explore Bedrock code/{{exit}} {{print}}'
    exit 0
    ;;
esac

"""
    marker = 'case "${1:-}" in\n'
    idx = original.index(marker)
    return original[:idx] + guard + original[idx:]


def prepare_workspace(
    task: ExploreTask,
    arm: str,
    ws: Path,
    bedrockc_bin: Path,
    build_cache: Path,
    proof_cache: Path,
) -> dict[str, str]:
    """Export HEAD cleanly via `git archive`, revert the task patch, apply arm config, and init a 1-commit git repo."""
    if ws.exists():
        shutil.rmtree(ws)
    ws.mkdir(parents=True, exist_ok=True)

    arc = run_cmd(["git", "archive", "HEAD"], cwd=REPO_ROOT)
    if arc.returncode != 0:
        raise RuntimeError(f"git archive failed: {arc.stderr.decode(errors='replace')}")
    untar = run_cmd(["tar", "-x", "-C", str(ws)], cwd=ws, input_bytes=arc.stdout)
    if untar.returncode != 0:
        raise RuntimeError(f"tar extract failed: {untar.stderr.decode(errors='replace')}")

    rev = (task.dir / "revert.patch").read_bytes()
    ap = run_cmd(["git", "apply", "--whitespace=nowarn"], cwd=ws, input_bytes=rev)
    if ap.returncode != 0:
        raise RuntimeError(f"revert.patch failed for {task.id}: {ap.stderr.decode(errors='replace')}")

    # Never expose task patches / prompts inside the exported workspace.
    shutil.rmtree(ws / "eval" / "explore_tasks", ignore_errors=True)

    if arm == "baseline":
        cm = ws / "CLAUDE.md"
        if cm.is_file():
            cm.write_text(strip_explore_from_claude_md(cm.read_text()))
        rm = ws / "README.md"
        if rm.is_file():
            rm.write_text(strip_explore_from_readme(rm.read_text()))
        drm = ws / "docs" / "README.md"
        if drm.is_file():
            drm.write_text(strip_explore_from_docs_readme(drm.read_text()))
        lm = ws / "bin" / "lang-maker"
        lm.write_text(make_baseline_lang_maker(lm.read_text()))
        lm.chmod(0o755)
    elif arm != "explore":
        raise ValueError(f"unknown arm: {arm}")

    # Fresh 1-commit git repo: zero history leak, while git diff/status/ls-files/grep work normally.
    for cmd in (
        ["git", "init", "-q"],
        ["git", "config", "user.name", "eval"],
        ["git", "config", "user.email", "eval@local"],
        ["git", "add", "-A"],
        ["git", "commit", "--no-gpg-sign", "-qm", "initial snapshot"],
        ["git", "tag", "eval-base"],
    ):
        r = run_cmd(cmd, cwd=ws)
        if r.returncode != 0:
            raise RuntimeError(f"{cmd} failed: {r.stderr.decode(errors='replace')}")

    env = os.environ.copy()
    env["BEDROCKC"] = str(bedrockc_bin)
    env["BEDROCK_BUILD_CACHE_DIR"] = str(build_cache)
    env["BEDROCK_PROOF_CACHE_DIR"] = str(proof_cache)
    return env


def apply_reference_solution(task: ExploreTask, ws: Path) -> None:
    """Restore HEAD's `.rkt` code files (leaving `tests/` untouched) to validate the task grader."""
    arc = run_cmd(["git", "archive", "HEAD", "--"] + task.code_files, cwd=REPO_ROOT)
    if arc.returncode != 0:
        raise RuntimeError(f"git archive code_files failed: {arc.stderr.decode(errors='replace')}")
    untar = run_cmd(["tar", "-x", "-C", str(ws)], cwd=ws, input_bytes=arc.stdout)
    if untar.returncode != 0:
        raise RuntimeError(f"tar extract code_files failed: {untar.stderr.decode(errors='replace')}")


def grade_workspace(task: ExploreTask, ws: Path, env: dict[str, str], log_dir: Path, timeout_s: float) -> dict:
    """Snapshot the agent's diff, lock down test files, apply hidden_test.patch, and run grade_cmd."""
    diff_stat = run_cmd(["git", "diff", "eval-base", "--numstat"], cwd=ws).stdout.decode(errors="replace")
    diff_full = run_cmd(["git", "diff", "eval-base"], cwd=ws).stdout.decode(errors="replace")
    untracked_out = run_cmd(["git", "ls-files", "--others", "--exclude-standard"], cwd=ws).stdout.decode(errors="replace")
    untracked = [
        p for p in untracked_out.splitlines()
        if p and not p.startswith(("build/", ".bedrock-", "compiler/target/"))
    ]
    if untracked:
        extra_diffs: list[str] = []
        for path in untracked:
            if path.endswith((".rkt", ".c", ".h", ".py", ".sh", ".mjs", ".rs")):
                d = run_cmd(["git", "diff", "--no-index", "--", "/dev/null", path], cwd=ws).stdout.decode(errors="replace")
                if d:
                    extra_diffs.append(d)
        if extra_diffs:
            diff_full = diff_full + ("\n" if diff_full and not diff_full.endswith("\n") else "") + "".join(extra_diffs)
    (log_dir / "agent.diff").write_text(diff_full)

    changed_files: list[str] = []
    added = removed = 0
    tampered_tests: list[str] = []
    for line in diff_stat.splitlines():
        parts = line.split("\t")
        if len(parts) == 3:
            a, r, path = parts
            changed_files.append(path)
            if a.isdigit():
                added += int(a)
            if r.isdigit():
                removed += int(r)
            if path in task.test_files or path.startswith("tests/") or path == "Makefile":
                tampered_tests.append(path)
    for path in untracked:
        if path not in changed_files:
            changed_files.append(path)
        if (path in task.test_files or path.startswith("tests/")) and path not in tampered_tests:
            tampered_tests.append(path)

    # Restore protected files from eval-base before applying hidden_test.patch so test/build edits cannot cheat.
    protected = list(set(task.test_files) | {"tests", "Makefile", "CLAUDE.md", "bin/lang-maker"})
    run_cmd(["git", "checkout", "eval-base", "--"] + protected, cwd=ws)
    run_cmd(["git", "clean", "-fd", "--", "tests"], cwd=ws)

    hidden = (task.dir / "hidden_test.patch").read_bytes()
    ap = run_cmd(["git", "apply", "--whitespace=nowarn"], cwd=ws, input_bytes=hidden)
    if ap.returncode != 0:
        return {
            "passed": False,
            "error": f"hidden_test.patch failed: {ap.stderr.decode(errors='replace')}",
            "seconds": 0.0,
            "changed_files": changed_files,
            "lines_added": added,
            "lines_removed": removed,
            "tampered_tests": tampered_tests,
        }

    t0 = time.monotonic()
    timed_out = False
    try:
        res = run_cmd(task.grade_cmd, cwd=ws, env=env, timeout=timeout_s, shell=True)
        rc = res.returncode
        out = res.stdout.decode(errors="replace")
        err = res.stderr.decode(errors="replace")
    except subprocess.TimeoutExpired as e:
        timed_out = True
        rc = -1
        out = (e.stdout or b"").decode(errors="replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
        err = (e.stderr or b"").decode(errors="replace") if isinstance(e.stderr, bytes) else (e.stderr or "")
    dt = time.monotonic() - t0

    (log_dir / "grade.stdout").write_text(out)
    (log_dir / "grade.stderr").write_text(err)
    return {
        "passed": rc == 0 and not timed_out,
        "returncode": rc,
        "timed_out": timed_out,
        "seconds": round(dt, 2),
        "changed_files": changed_files,
        "lines_added": added,
        "lines_removed": removed,
        "tampered_tests": tampered_tests,
        "log_tail": (out + "\n" + err)[-2000:].strip(),
    }


EXPLORE_CMD_RE = re.compile(
    r"(?:bin/lang-maker|bedrockc)\s+(" + "|".join(re.escape(c) for c in EXPLORE_SUBCMDS) + r")\b"
)
BUILD_CMD_RE = re.compile(r"\b(?:make|lang-maker\s+(?:check|build|test|profile)|bedrockc\s+(?:check|build|test))\b")
BASH_EDIT_RE = re.compile(
    r"(?:open\([^)]*['\"](?:[wa][b+]*|r\+b?)['\"]|\.write_text\(|sed\s+-i|perl\s+-[a-z]*i|(?:^|[;&|]\s*)patch(?:\s|$)|git\s+apply|>\s*[^\s>]+\.rkt\b)"
)
BASH_GREP_RE = re.compile(r"\b(?:grep|rg|git\s+grep)\b")
BASH_READ_RE = re.compile(r"\b(?:sed\s+-n|cat|head|tail|nl)\b[^\n|;]*\.rkt\b")
RKT_PATH_RE = re.compile(r"[\w./-]+\.rkt\b")


def analyze_transcript(transcript_path: Path | None) -> dict:
    """Extract localization cost, peak context, and explore-tool telemetry from stream-json or session JSONL."""
    empty = {
        "turns": 0,
        "turns_before_first_edit": None,
        "tool_calls_before_first_edit": 0,
        "tokens_before_first_edit": {"input": 0, "cache_creation": 0, "cache_read": 0, "output": 0, "total_in": 0},
        "peak_context_tokens": 0,
        "unique_files_read": 0,
        "bash_greps": 0,
        "bash_reads": 0,
        "explore_commands": {},
        "explore_total": 0,
        "build_check_commands": 0,
        "tool_calls": {},
    }
    if not transcript_path or not transcript_path.is_file():
        return empty

    seen_msgs: set[str] = set()
    turns = 0
    first_edit_turn: int | None = None
    tool_calls: dict[str, int] = {}
    tools_before_edit = 0
    files_read: set[str] = set()
    bash_greps = 0
    bash_reads = 0
    explore_cmds: dict[str, int] = {}
    build_cmds = 0
    peak_ctx = 0
    loc_tok = {"input": 0, "cache_creation": 0, "cache_read": 0, "output": 0}

    for line in transcript_path.read_text(errors="replace").splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if ev.get("type") != "assistant":
            continue
        msg = ev.get("message") or {}
        mid = msg.get("id") or f"line-{turns}"
        is_new_msg = mid not in seen_msgs
        if is_new_msg:
            seen_msgs.add(mid)
            turns += 1
            u = msg.get("usage") or {}
            inp = int(u.get("input_tokens") or 0)
            cc = int(u.get("cache_creation_input_tokens") or 0)
            cr = int(u.get("cache_read_input_tokens") or 0)
            out = int(u.get("output_tokens") or 0)
            ctx = inp + cc + cr
            if ctx > peak_ctx:
                peak_ctx = ctx
            if first_edit_turn is None:
                loc_tok["input"] += inp
                loc_tok["cache_creation"] += cc
                loc_tok["cache_read"] += cr
                loc_tok["output"] += out

        for block in msg.get("content") or []:
            if not isinstance(block, dict) or block.get("type") != "tool_use":
                continue
            name = block.get("name", "?")
            tool_calls[name] = tool_calls.get(name, 0) + 1
            inp_obj = block.get("input") or {}
            cmd_s = str(inp_obj.get("command") or "") if name == "Bash" else ""
            is_edit = name in ("Edit", "Write") or (name == "Bash" and bool(BASH_EDIT_RE.search(cmd_s)))
            if is_edit and first_edit_turn is None:
                first_edit_turn = turns
            elif first_edit_turn is None:
                tools_before_edit += 1
            if name == "Read":
                fp = str(inp_obj.get("file_path") or "")
                if fp:
                    files_read.add(fp)
            elif name == "Bash":
                for m in EXPLORE_CMD_RE.finditer(cmd_s):
                    sub = m.group(1)
                    explore_cmds[sub] = explore_cmds.get(sub, 0) + 1
                if BUILD_CMD_RE.search(cmd_s):
                    build_cmds += 1
                if BASH_GREP_RE.search(cmd_s):
                    bash_greps += len(BASH_GREP_RE.findall(cmd_s))
                if BASH_READ_RE.search(cmd_s):
                    bash_reads += len(BASH_READ_RE.findall(cmd_s))
                    for rp in RKT_PATH_RE.findall(cmd_s):
                        files_read.add(rp)

    loc_tok["total_in"] = loc_tok["input"] + loc_tok["cache_creation"] + loc_tok["cache_read"]
    return {
        "turns": turns,
        "turns_before_first_edit": first_edit_turn if first_edit_turn is not None else turns,
        "tool_calls_before_first_edit": tools_before_edit,
        "tokens_before_first_edit": loc_tok,
        "peak_context_tokens": peak_ctx,
        "unique_files_read": len(files_read),
        "bash_greps": bash_greps,
        "bash_reads": bash_reads,
        "explore_commands": explore_cmds,
        "explore_total": sum(explore_cmds.values()),
        "build_check_commands": build_cmds,
        "tool_calls": tool_calls,
    }


def run_one_trial(
    task: ExploreTask,
    arm: str,
    trial_idx: int,
    agent_name: str,
    work_root: Path,
    results_dir: Path,
    bedrockc_bin: Path,
    build_cache: Path,
    proof_cache: Path,
    model: str | None,
    effort: str | None,
    max_budget_usd: float | None,
    max_turns: int | None,
    timeout_s: float,
    grade_timeout_s: float,
    keep_workspace: bool,
    slot_id: int = 0,
) -> dict:
    tag = f"{task.id}/{arm}/t{trial_idx}"
    # Reuse a fixed slot directory across trials so BEDROCK_BUILD_CACHE_DIR gets high CGU cache
    # hit rates (LLVM debug/loc paths stay identical across trials).
    if keep_workspace:
        ws = work_root / "workspaces" / task.id / f"{arm}-t{trial_idx}"
    else:
        ws = work_root / "slots" / f"slot-{slot_id}"
    log_dir = results_dir / task.id / arm / f"t{trial_idx}"
    log_dir.mkdir(parents=True, exist_ok=True)

    log(f"START {tag} ({agent_name})")
    env = prepare_workspace(task, arm, ws, bedrockc_bin, build_cache, proof_cache)

    if agent_name == "reference":
        apply_reference_solution(task, ws)
        agent_res = AgentResult(agent="reference", ok=True, stop_reason="applied HEAD reference files", turns=0, cost_usd=0.0)
    elif agent_name == "noop":
        agent_res = AgentResult(agent="noop", ok=True, stop_reason="left reverted workspace unchanged", turns=0, cost_usd=0.0)
    else:
        agent = ExploreClaudeAgent() if agent_name == "claude-code" else get_agent(agent_name)
        forbidden = [str(REPO_ROOT), "eval/explore_tasks", "hidden_test.patch"]
        if arm == "baseline":
            forbidden.append(str(bedrockc_bin))
        # ExternalAgent expects a 4-level log_dir (<run>/<task>/<arm>/t<k>/<phase>) so its queue lands under results_dir.
        agent_log_dir = log_dir / "agent" if agent_name == "external" else log_dir
        spec = RunSpec(
            prompt=task.prompt,
            workspace=ws,
            env=env,
            log_dir=agent_log_dir,
            solution_dir=None,
            forbidden=forbidden,
            model=model,
            effort=effort,
            max_budget_usd=max_budget_usd,
            max_turns=max_turns,
            timeout_s=timeout_s,
        )
        agent_res = agent.run(spec)

    tpath = Path(agent_res.transcript) if agent_res.transcript else None
    telemetry = analyze_transcript(tpath)
    grade = grade_workspace(task, ws, env, log_dir, grade_timeout_s)

    if not keep_workspace:
        shutil.rmtree(ws, ignore_errors=True)

    rec = {
        "task": task.id,
        "category": task.category,
        "difficulty": task.difficulty,
        "arm": arm,
        "trial": trial_idx,
        "agent": agent_res.to_dict(),
        "telemetry": telemetry,
        "grade": grade,
    }
    dump_json(log_dir / "trial.json", rec)
    status = "PASS" if grade["passed"] else "FAIL"
    cost_s = f"${agent_res.cost_usd:.3f}" if agent_res.cost_usd is not None else "-"
    log(
        f"DONE  {tag}: {status}  cost={cost_s}  turns={agent_res.turns}  "
        f"loc_turns={telemetry['turns_before_first_edit']}  "
        f"explore={telemetry['explore_total']}  grade={grade['seconds']}s"
    )
    return rec


def _med(vals: list[float]) -> float | None:
    return statistics.median(vals) if vals else None


def _fmt_num(v: float | None, fmt: str = "{:.1f}") -> str:
    return "-" if v is None else fmt.format(v)


def _fmt_k(v: float | None) -> str:
    if v is None:
        return "-"
    return f"{v / 1000.0:.1f}k"


def _fmt_delta(base: float | None, treat: float | None) -> str:
    if base is None or treat is None or base == 0:
        return "-"
    pct = (treat - base) / base * 100.0
    return f"{pct:+.0f}%"


def write_report(results_dir: Path) -> tuple[Path, Path]:
    trials: list[dict] = []
    for p in sorted(results_dir.rglob("trial.json")):
        rec = json.loads(p.read_text())
        tp = rec.get("agent", {}).get("transcript")
        if tp and Path(tp).is_file():
            rec["telemetry"] = analyze_transcript(Path(tp))
        trials.append(rec)

    by_task_arm: dict[tuple[str, str], list[dict]] = {}
    task_ids: list[str] = []
    for t in trials:
        tid = t["task"]
        if tid not in task_ids:
            task_ids.append(tid)
        by_task_arm.setdefault((tid, t["arm"]), []).append(t)

    def summarize(group: list[dict]) -> dict:
        if not group:
            return {}
        n = len(group)
        passed = sum(1 for g in group if g["grade"]["passed"])
        costs = [g["agent"]["cost_usd"] for g in group if g["agent"].get("cost_usd") is not None]
        turns = [g["agent"]["turns"] for g in group if g["agent"].get("turns") is not None]
        secs = [g["agent"]["seconds"] for g in group if g["agent"].get("seconds") is not None]
        loc_turns = [g["telemetry"]["turns_before_first_edit"] for g in group if g["telemetry"].get("turns_before_first_edit") is not None]
        loc_in = [g["telemetry"]["tokens_before_first_edit"]["total_in"] for g in group]
        peak_ctx = [g["telemetry"]["peak_context_tokens"] for g in group]
        reads = [g["telemetry"]["tool_calls"].get("Read", 0) + g["telemetry"].get("bash_reads", 0) for g in group]
        greps = [g["telemetry"]["tool_calls"].get("Grep", 0) + g["telemetry"].get("bash_greps", 0) for g in group]
        uniq_files = [g["telemetry"]["unique_files_read"] for g in group]
        explore_tot = [g["telemetry"]["explore_total"] for g in group]
        explore_breakdown: dict[str, int] = {}
        for g in group:
            for k, v in (g["telemetry"].get("explore_commands") or {}).items():
                explore_breakdown[k] = explore_breakdown.get(k, 0) + v
        return {
            "n": n,
            "passed": passed,
            "pass_rate": passed / n,
            "med_cost_usd": _med(costs),
            "med_turns": _med(turns),
            "med_seconds": _med(secs),
            "med_loc_turns": _med(loc_turns),
            "med_loc_tokens_in": _med(loc_in),
            "med_peak_ctx": _med(peak_ctx),
            "med_reads": _med(reads),
            "med_greps": _med(greps),
            "med_unique_files_read": _med(uniq_files),
            "med_explore_calls": _med(explore_tot),
            "explore_breakdown": explore_breakdown,
        }

    summary_rows = []
    lines = [
        f"# Explore Tooling A/B Evaluation (`{results_dir.name}`)",
        "",
        "| Task | Arm | Pass | Cost ($) | Loc In Tok | Loc Turns | Total Turns | Peak Ctx | Read / Grep / Files | Explore |",
        "| :--- | :--- | :---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: |",
    ]
    for tid in task_ids:
        b = summarize(by_task_arm.get((tid, "baseline"), []))
        e = summarize(by_task_arm.get((tid, "explore"), []))
        summary_rows.append({"task": tid, "baseline": b, "explore": e})
        for arm_name, s in (("baseline", b), ("explore", e)):
            if not s:
                continue
            lines.append(
                f"| `{tid}` | {arm_name} | {s['passed']}/{s['n']} | "
                f"{_fmt_num(s['med_cost_usd'], '${:.3f}')} | "
                f"{_fmt_k(s['med_loc_tokens_in'])} | "
                f"{_fmt_num(s['med_loc_turns'])} | "
                f"{_fmt_num(s['med_turns'])} | "
                f"{_fmt_k(s['med_peak_ctx'])} | "
                f"{_fmt_num(s['med_reads'], '{:.0f}')} / {_fmt_num(s['med_greps'], '{:.0f}')} / {_fmt_num(s['med_unique_files_read'], '{:.0f}')} | "
                f"{_fmt_num(s['med_explore_calls'], '{:.0f}')} |"
            )
        if b and e:
            lines.append(
                f"| `{tid}` | **delta** | — | "
                f"**{_fmt_delta(b['med_cost_usd'], e['med_cost_usd'])}** | "
                f"**{_fmt_delta(b['med_loc_tokens_in'], e['med_loc_tokens_in'])}** | "
                f"{_fmt_delta(b['med_loc_turns'], e['med_loc_turns'])} | "
                f"{_fmt_delta(b['med_turns'], e['med_turns'])} | "
                f"{_fmt_delta(b['med_peak_ctx'], e['med_peak_ctx'])} | — | — |"
            )

    all_b = summarize([t for t in trials if t["arm"] == "baseline"])
    all_e = summarize([t for t in trials if t["arm"] == "explore"])
    lines += [
        "",
        "## Overall (median across all trials)",
        "",
        "| Arm | Pass | Cost ($) | Loc In Tok | Loc Turns | Total Turns | Peak Ctx | Read / Grep / Files | Explore |",
        "| :--- | :---: | ---: | ---: | ---: | ---: | ---: | :---: | ---: |",
    ]
    for arm_name, s in (("baseline", all_b), ("explore", all_e)):
        if not s:
            continue
        lines.append(
            f"| {arm_name} | {s['passed']}/{s['n']} ({s['pass_rate']*100:.0f}%) | "
            f"{_fmt_num(s['med_cost_usd'], '${:.3f}')} | "
            f"{_fmt_k(s['med_loc_tokens_in'])} | "
            f"{_fmt_num(s['med_loc_turns'])} | "
            f"{_fmt_num(s['med_turns'])} | "
            f"{_fmt_k(s['med_peak_ctx'])} | "
            f"{_fmt_num(s['med_reads'], '{:.0f}')} / {_fmt_num(s['med_greps'], '{:.0f}')} / {_fmt_num(s['med_unique_files_read'], '{:.0f}')} | "
            f"{_fmt_num(s['med_explore_calls'], '{:.0f}')} |"
        )
    if all_b and all_e:
        lines.append(
            f"| **delta** | — | "
            f"**{_fmt_delta(all_b['med_cost_usd'], all_e['med_cost_usd'])}** | "
            f"**{_fmt_delta(all_b['med_loc_tokens_in'], all_e['med_loc_tokens_in'])}** | "
            f"{_fmt_delta(all_b['med_loc_turns'], all_e['med_loc_turns'])} | "
            f"{_fmt_delta(all_b['med_turns'], all_e['med_turns'])} | "
            f"{_fmt_delta(all_b['med_peak_ctx'], all_e['med_peak_ctx'])} | — | — |"
        )

    if all_e and all_e.get("explore_breakdown"):
        lines += ["", "## Explore Command Usage", ""]
        for cmd, cnt in sorted(all_e["explore_breakdown"].items(), key=lambda kv: (-kv[1], kv[0])):
            lines.append(f"- `{cmd}`: {cnt}")

    md_path = results_dir / "report.md"
    js_path = results_dir / "summary.json"
    md_path.write_text("\n".join(lines) + "\n")
    dump_json(js_path, {"tasks": summary_rows, "overall": {"baseline": all_b, "explore": all_e}, "trials": trials})
    return js_path, md_path


def csv(s: str | None) -> list[str] | None:
    return [x.strip() for x in s.split(",") if x.strip()] if s else None


def cmd_list(_args) -> None:
    for t in load_tasks():
        print(f"{t.id:20} {t.difficulty:7} {t.category:28} ({len(t.code_files):2} rkt)  {t.title}")


def cmd_validate(args) -> None:
    tasks = load_tasks(csv(args.tasks))
    work_root = Path(args.work_root).resolve()
    bedrockc_bin, build_cache, proof_cache = ensure_toolchain(work_root)
    stamp = time.strftime("%Y%m%d-%H%M%S")
    results_dir = Path(args.results) / f"explore-validate-{stamp}"
    ok = True

    for agent_name in ("noop", "reference"):
        arm = "baseline" if agent_name == "noop" else "explore"
        for task in tasks:
            rec = run_one_trial(
                task=task,
                arm=arm,
                trial_idx=1,
                agent_name=agent_name,
                work_root=work_root,
                results_dir=results_dir / agent_name,
                bedrockc_bin=bedrockc_bin,
                build_cache=build_cache,
                proof_cache=proof_cache,
                model=None,
                effort=None,
                max_budget_usd=None,
                max_turns=None,
                timeout_s=600,
                grade_timeout_s=args.grade_timeout,
                keep_workspace=args.keep_workspace,
            )
            passed = rec["grade"]["passed"]
            if agent_name == "noop" and passed:
                ok = False
                print(f"FAIL noop {task.id}: hidden test unexpectedly PASSED on reverted workspace!")
            elif agent_name == "reference" and not passed:
                ok = False
                print(f"FAIL reference {task.id}: hidden test FAILED on HEAD reference!\n{rec['grade'].get('log_tail', '')}")
            else:
                want = "failed as expected" if agent_name == "noop" else "passed as expected"
                print(f"OK   {agent_name:9} {task.id:20} ({want}, {rec['grade']['seconds']}s)")

    if not ok:
        raise SystemExit(1)
    print(f"All {len(tasks)} explore eval tasks validated cleanly (noop fails, reference passes).")


def cmd_run(args) -> None:
    tasks = load_tasks(csv(args.tasks))
    arms = csv(args.arms) or list(ARMS)
    for a in arms:
        if a not in ARMS:
            raise SystemExit(f"unknown arm {a!r}; expected one of: {', '.join(ARMS)}")
    work_root = Path(args.work_root).resolve()
    bedrockc_bin, build_cache, proof_cache = ensure_toolchain(work_root)
    run_id = args.run_id or time.strftime("%Y%m%d-%H%M%S") + f"-explore-{args.agent}"
    results_dir = Path(args.results) / run_id
    results_dir.mkdir(parents=True, exist_ok=True)
    dump_json(
        results_dir / "config.json",
        {
            "run_id": run_id,
            "tasks": [t.id for t in tasks],
            "arms": arms,
            "agent": args.agent,
            "trials": args.trials,
            "model": args.model,
            "effort": args.effort,
            "max_budget_usd": args.max_budget_usd,
            "max_turns": args.max_turns,
            "head_sha": run_cmd(["git", "rev-parse", "HEAD"], cwd=REPO_ROOT).stdout.decode().strip(),
        },
    )

    jobs_list = [(t, arm, k) for t in tasks for k in range(1, args.trials + 1) for arm in arms]
    if args.jobs <= 1:
        for t, arm, k in jobs_list:
            run_one_trial(
                t, arm, k, args.agent, work_root, results_dir, bedrockc_bin, build_cache, proof_cache,
                args.model, args.effort, args.max_budget_usd, args.max_turns,
                args.timeout, args.grade_timeout, args.keep_workspace, slot_id=0,
            )
    else:
        slots: queue.Queue[int] = queue.Queue()
        for sid in range(args.jobs):
            slots.put(sid)

        def worker(t: ExploreTask, arm: str, k: int) -> dict:
            sid = slots.get()
            try:
                return run_one_trial(
                    t, arm, k, args.agent, work_root, results_dir, bedrockc_bin, build_cache, proof_cache,
                    args.model, args.effort, args.max_budget_usd, args.max_turns,
                    args.timeout, args.grade_timeout, args.keep_workspace, slot_id=sid,
                )
            finally:
                slots.put(sid)

        with concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
            futs = [pool.submit(worker, t, arm, k) for t, arm, k in jobs_list]
            for f in concurrent.futures.as_completed(futs):
                f.result()

    _, md = write_report(results_dir)
    log(f"wrote {md}")
    print()
    print(md.read_text())


def cmd_report(args) -> None:
    _, md = write_report(Path(args.dir))
    print(md.read_text())


def main() -> None:
    p = argparse.ArgumentParser(description="Paired A/B harness for Bedrock code-exploration tooling.")
    p.add_argument("--work-root", default=str(DEFAULT_WORK))
    p.add_argument("--results", default=str(EVAL_ROOT / "results"))
    p.add_argument("--grade-timeout", type=float, default=600.0)
    p.add_argument("--keep-workspace", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)

    sub.add_parser("list", help="List available explore eval tasks")

    pv = sub.add_parser("validate", help="Validate tasks with noop (must fail) and reference (must pass)")
    pv.add_argument("--tasks", help="Comma-separated task IDs")

    pr = sub.add_parser("run", help="Run paired A/B evaluation")
    pr.add_argument("--agent", default="claude-code", help="claude-code, external, reference, or noop")
    pr.add_argument("--arms", default="baseline,explore", help="Comma-separated arms: baseline,explore")
    pr.add_argument("--tasks", help="Comma-separated task IDs (default: all)")
    pr.add_argument("--trials", type=int, default=1)
    pr.add_argument("--jobs", type=int, default=1)
    pr.add_argument("--run-id", help="Custom result directory name")
    pr.add_argument("--model", help="Model name passed to agent")
    pr.add_argument("--effort", help="Reasoning effort passed to agent")
    pr.add_argument("--max-budget-usd", type=float, default=5.0)
    pr.add_argument("--max-turns", type=int, default=None)
    pr.add_argument("--timeout", type=float, default=900.0)

    prep = sub.add_parser("report", help="Re-generate report for a results directory")
    prep.add_argument("dir", help="Results directory path")

    args = p.parse_args()
    if args.cmd == "list":
        cmd_list(args)
    elif args.cmd == "validate":
        cmd_validate(args)
    elif args.cmd == "run":
        cmd_run(args)
    elif args.cmd == "report":
        cmd_report(args)


if __name__ == "__main__":
    main()
