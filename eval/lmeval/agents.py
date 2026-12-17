"""Agent adapters.

  reference    installs the task's stored reference solution for the language. Costs
               nothing; validates tasks, graders and the whole pipeline.
  noop         leaves the starter stub in place. Every hidden suite should fail on it.
  claude-code  runs Claude Code headless (`claude -p`) in the workspace and records its
               full stream-json transcript, turns, tokens, cost and tool use.
  external     hands each phase to an outside orchestrator, such as a parent Claude Code
               session that runs every phase as a subagent: it queues a request (workspace
               and prompt) and waits for a done file, then audits the subagent's transcript.

To add another agent (another CLI, another model provider), subclass Agent and register
it in AGENTS: it gets a prompt, a workspace and an environment, and returns AgentResult.
"""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import time
from dataclasses import asdict, dataclass, field
from datetime import datetime
from pathlib import Path

from .workspace import install_solution


@dataclass
class AgentResult:
    agent: str
    ok: bool  # the agent ran to completion (not: the solution is right)
    seconds: float = 0.0
    stop_reason: str = ""
    turns: int | None = None
    cost_usd: float | None = None
    tokens: dict = field(default_factory=dict)
    tool_calls: dict = field(default_factory=dict)
    bash_commands: int = 0
    files_read: list[str] = field(default_factory=list)
    model: str | None = None
    error: str | None = None
    contamination: list[str] = field(default_factory=list)
    transcript: str | None = None
    final_message: str | None = None
    outside_paths: list[str] = field(default_factory=list)  # paths used outside the workspace
    started: float | None = None  # epoch seconds the agent began work, when known

    def to_dict(self) -> dict:
        return asdict(self)


@dataclass
class RunSpec:
    prompt: str
    workspace: Path
    env: dict
    log_dir: Path
    solution_dir: Path | None  # for the reference agent
    forbidden: list[str]  # path fragments the agent must not touch (contamination audit)
    model: str | None = None
    effort: str | None = None
    max_budget_usd: float | None = None
    max_turns: int | None = None
    timeout_s: float = 3600


class Agent:
    name = "base"

    def run(self, spec: RunSpec) -> AgentResult:
        raise NotImplementedError


class ReferenceAgent(Agent):
    name = "reference"

    def run(self, spec):
        if spec.solution_dir is None or not spec.solution_dir.is_dir():
            return AgentResult(self.name, ok=False, error="no reference solution for this language/phase")
        install_solution(spec.workspace, spec.solution_dir)
        return AgentResult(self.name, ok=True, stop_reason="installed reference solution", turns=0, cost_usd=0.0)


class NoopAgent(Agent):
    name = "noop"

    def run(self, spec):
        return AgentResult(self.name, ok=True, stop_reason="left the stub in place", turns=0, cost_usd=0.0)


class ClaudeCodeAgent(Agent):
    """Claude Code in print mode with a fixed, minimal tool set and no user configuration."""

    name = "claude-code"
    TOOLS = "Bash,Read,Edit,Write,Glob,Grep"
    # Session variables of an enclosing Claude Code session that would confuse a nested one.
    STRIP_ENV = ("CLAUDECODE", "CLAUDE_CODE_ENTRYPOINT", "CLAUDE_CODE_SESSION_ID", "CLAUDE_PID",
                 "CLAUDE_CODE_CHILD_SESSION", "CLAUDE_CODE_REMOTE_SESSION_ID", "CLAUDE_CODE_MESSAGING_SOCKET",
                 "CLAUDE_CODE_MESSAGING_TOKEN", "CLAUDE_AFTER_LAST_COMPACT")

    def __init__(self, binary: str | None = None, extra_args: list[str] | None = None):
        self.binary = binary or os.environ.get("LMEVAL_CLAUDE", "claude")
        self.extra_args = extra_args or []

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
            "--safe-mode",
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

    def run(self, spec):
        spec.log_dir.mkdir(parents=True, exist_ok=True)
        transcript = spec.log_dir / "transcript.jsonl"
        stderr_path = spec.log_dir / "agent.stderr"
        env = {k: v for k, v in spec.env.items() if k not in self.STRIP_ENV}
        cmd = self.command(spec)
        (spec.log_dir / "command.json").write_text(json.dumps(cmd[:2] + ["<prompt>"] + cmd[3:], indent=1))
        t0 = time.monotonic()
        timed_out = False
        with open(transcript, "w") as out, open(stderr_path, "w") as err:
            proc = subprocess.Popen(cmd, cwd=spec.workspace, env=env, stdout=out, stderr=err,
                                    stdin=subprocess.DEVNULL, start_new_session=True)
            try:
                proc.wait(timeout=spec.timeout_s)
            except subprocess.TimeoutExpired:
                timed_out = True
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.wait()
        seconds = time.monotonic() - t0
        res = parse_stream_json(transcript, self.name, spec.forbidden)
        res.seconds = seconds
        res.transcript = str(transcript)
        if timed_out:
            res.ok = False
            res.stop_reason = "wall_timeout"
        elif proc.returncode != 0 and not res.stop_reason:
            res.ok = False
            res.error = f"claude exited {proc.returncode}: {stderr_path.read_text()[-2000:]}"
        return res


def parse_stream_json(path: Path, agent: str, forbidden: list[str]) -> AgentResult:
    """Extracts metrics from a Claude Code stream-json transcript."""
    res = AgentResult(agent, ok=False)
    tool_calls: dict[str, int] = {}
    files_read: list[str] = []
    contamination: list[str] = []
    bash = 0
    last_text = None
    final = None
    try:
        lines = path.read_text(errors="replace").splitlines()
    except OSError:
        lines = []
    for line in lines:
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        t = ev.get("type")
        if t == "system" and ev.get("subtype") == "init":
            res.model = ev.get("model")
        elif t == "assistant":
            for block in (ev.get("message") or {}).get("content") or []:
                if block.get("type") == "tool_use":
                    name = block.get("name", "?")
                    tool_calls[name] = tool_calls.get(name, 0) + 1
                    inp = json.dumps(block.get("input") or {})
                    if name == "Bash":
                        bash += 1
                    if name == "Read":
                        files_read.append(str((block.get("input") or {}).get("file_path", "")))
                    for frag in forbidden:
                        if frag and frag in inp:
                            contamination.append(f"{name}: {inp[:300]}")
                            break
                elif block.get("type") == "text":
                    last_text = block.get("text")
        elif t == "result":
            final = ev
    if final:
        res.ok = not final.get("is_error", False)
        res.stop_reason = final.get("subtype", "")
        res.turns = final.get("num_turns")
        res.cost_usd = final.get("total_cost_usd")
        usage = final.get("usage") or {}
        res.tokens = {
            "input": usage.get("input_tokens"),
            "output": usage.get("output_tokens"),
            "cache_read": usage.get("cache_read_input_tokens"),
            "cache_creation": usage.get("cache_creation_input_tokens"),
        }
        res.final_message = (final.get("result") or last_text or "")[-2000:]
        if final.get("is_error"):
            res.error = str(final.get("result") or final.get("subtype"))[:2000]
    else:
        res.stop_reason = "no_result_event"
        res.final_message = (last_text or "")[-2000:]
    res.tool_calls = tool_calls
    res.bash_commands = bash
    res.files_read = files_read[:200]
    res.contamination = contamination[:20]
    return res


class ExternalAgent(Agent):
    """Hands the phase to an outside orchestrator and waits for it.

    For each phase it writes <run>/queue/<id>.json with the workspace, the prompt and the
    forbidden paths, then polls for <run>/queue/<id>.done.json. The done file may hold:
    ok, seconds, final_message, error, tokens, tool_uses, and transcript: the path of the
    subagent's Claude Code session JSONL, which is parsed for turns, tokens, tool calls and
    contamination exactly as for the claude-code agent.
    """

    name = "external"
    POLL_S = 3.0

    def run(self, spec):
        phase_dir = spec.log_dir  # <run>/<task>/<lang>/t<k>/<phase>
        run_dir = phase_dir.parents[3]
        rid = "-".join(phase_dir.parts[-4:])
        queue = run_dir / "queue"
        queue.mkdir(parents=True, exist_ok=True)
        req, done = queue / f"{rid}.json", queue / f"{rid}.done.json"
        if done.exists():
            done.unlink()
        req.write_text(json.dumps({
            "id": rid, "workspace": str(spec.workspace), "prompt": spec.prompt,
            "forbidden": spec.forbidden, "timeout_s": spec.timeout_s, "created": time.time(),
        }, indent=2))
        t0 = time.time()
        while not done.exists():
            if time.time() - t0 > spec.timeout_s:
                return AgentResult(self.name, ok=False, seconds=time.time() - t0, error="timed out waiting for the orchestrator")
            time.sleep(self.POLL_S)
        time.sleep(0.5)  # let the writer finish
        try:
            d = json.loads(done.read_text())
        except ValueError as e:
            return AgentResult(self.name, ok=False, seconds=time.time() - t0, error=f"unreadable done file: {e}")
        res = AgentResult(self.name, ok=bool(d.get("ok", True)))
        tpath = d.get("transcript")
        if tpath and Path(tpath).exists():
            spec.log_dir.mkdir(parents=True, exist_ok=True)
            shutil.copy(tpath, spec.log_dir / "transcript.jsonl")
            res = parse_session_jsonl(Path(tpath), self.name, spec.forbidden, spec.workspace)
            res.ok = bool(d.get("ok", True))
            res.transcript = str(spec.log_dir / "transcript.jsonl")
        res.seconds = float(d.get("seconds") or (time.time() - t0))
        if d.get("started"):
            res.started = float(d["started"])
        res.final_message = d.get("final_message") or res.final_message
        res.error = d.get("error") or res.error
        if d.get("tokens") and not res.tokens:
            res.tokens = d["tokens"]
        if d.get("tool_uses") and not res.tool_calls:
            res.tool_calls = {"total": d["tool_uses"]}
        return res


def _epoch(ts: str) -> float | None:
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp()
    except (ValueError, AttributeError):
        return None


def parse_session_jsonl(path: Path, agent: str, forbidden: list[str], workspace: Path) -> AgentResult:
    """Extracts metrics from a Claude Code session transcript (one JSON object per line),
    as written for a subagent. Also lists paths the agent touched outside its workspace."""
    res = AgentResult(agent, ok=True)
    tool_calls: dict[str, int] = {}
    files_read: list[str] = []
    contamination: list[str] = []
    outside: list[str] = []
    bash = turns = 0
    tok = {"input": 0, "output": 0, "cache_read": 0, "cache_creation": 0}
    seen_msgs: set = set()
    last_text = None
    ws = str(workspace)
    path_re = re.compile(r"(/(?:home|tmp|root|opt|usr/local)/[^\s\"'`;|&)]*)")
    for line in path.read_text(errors="replace").splitlines():
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        if res.started is None and ev.get("timestamp"):
            res.started = _epoch(ev["timestamp"])
        if ev.get("type") != "assistant":
            continue
        msg = ev.get("message") or {}
        res.model = res.model or msg.get("model")
        mid = msg.get("id")
        if mid not in seen_msgs:  # a message can be split over several lines
            seen_msgs.add(mid)
            turns += 1
            u = msg.get("usage") or {}
            tok["input"] += u.get("input_tokens") or 0
            tok["output"] += u.get("output_tokens") or 0
            tok["cache_read"] += u.get("cache_read_input_tokens") or 0
            tok["cache_creation"] += u.get("cache_creation_input_tokens") or 0
        for block in msg.get("content") or []:
            if not isinstance(block, dict):
                continue
            if block.get("type") == "tool_use":
                name = block.get("name", "?")
                tool_calls[name] = tool_calls.get(name, 0) + 1
                inp_obj = block.get("input") or {}
                inp = json.dumps(inp_obj)
                if name == "Bash":
                    bash += 1
                if name == "Read":
                    files_read.append(str(inp_obj.get("file_path", "")))
                for frag in forbidden:
                    if frag and frag in inp:
                        contamination.append(f"{name}: {inp[:300]}")
                        break
                for m in path_re.findall(inp):
                    if not m.startswith(ws) and "/toolchain/" not in m and m not in outside:
                        outside.append(m)
            elif block.get("type") == "text":
                last_text = block.get("text")
    res.turns, res.tokens, res.tool_calls = turns, tok, tool_calls
    res.bash_commands, res.files_read = bash, files_read
    res.contamination = contamination
    res.outside_paths = outside[:50]
    res.final_message = last_text
    return res


AGENTS = {"reference": ReferenceAgent, "noop": NoopAgent, "claude-code": ClaudeCodeAgent,
          "external": ExternalAgent}


def get_agent(name: str) -> Agent:
    if name not in AGENTS:
        raise SystemExit(f"unknown agent {name!r}; known: {', '.join(AGENTS)}")
    return AGENTS[name]()
