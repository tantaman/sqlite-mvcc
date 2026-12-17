"""Small helpers shared by the harness: running commands with timing, files, stats."""

from __future__ import annotations

import json
import math
import os
import shutil
import signal
import subprocess
import time
from dataclasses import dataclass
from pathlib import Path


@dataclass
class CmdResult:
    cmd: list[str]
    returncode: int  # negative: killed by that signal; 124: timed out
    seconds: float
    stdout: str
    stderr: str
    timed_out: bool = False

    @property
    def ok(self) -> bool:
        return self.returncode == 0 and not self.timed_out

    def tail(self, n: int = 4000) -> str:
        text = (self.stderr or "") + ("\n" if self.stderr and self.stdout else "") + (self.stdout or "")
        return text[-n:]


def run(
    cmd: list[str],
    cwd: Path | None = None,
    env: dict | None = None,
    timeout: float | None = None,
    input: str | None = None,
) -> CmdResult:
    """Runs cmd in its own process group so a timeout kills everything it started."""
    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        stdin=subprocess.PIPE if input is not None else subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        errors="replace",
        start_new_session=True,
    )
    try:
        out, err = proc.communicate(input=input, timeout=timeout)
        return CmdResult(cmd, proc.returncode, time.monotonic() - t0, out, err)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        out, err = proc.communicate()
        return CmdResult(cmd, 124, time.monotonic() - t0, out or "", err or "", timed_out=True)


def write(path: Path, text: str, executable: bool = False) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text)
    if executable:
        path.chmod(0o755)


def copy_tree(src: Path, dst: Path, ignore: list[str] | None = None) -> None:
    shutil.copytree(src, dst, dirs_exist_ok=True, ignore=shutil.ignore_patterns(*(ignore or [])))


def rm_rf(path: Path) -> None:
    if path.is_symlink() or path.is_file():
        path.unlink()
    elif path.is_dir():
        shutil.rmtree(path)


def which(name: str) -> str | None:
    return shutil.which(name)


def median(xs: list[float]) -> float | None:
    xs = sorted(x for x in xs if x is not None)
    if not xs:
        return None
    n = len(xs)
    return xs[n // 2] if n % 2 else (xs[n // 2 - 1] + xs[n // 2]) / 2


def mean(xs: list[float]) -> float | None:
    xs = [x for x in xs if x is not None]
    return sum(xs) / len(xs) if xs else None


def geomean(xs: list[float]) -> float | None:
    xs = [x for x in xs if x is not None and x > 0]
    return math.exp(sum(math.log(x) for x in xs) / len(xs)) if xs else None


def stderr_of_mean(xs: list[float]) -> float | None:
    xs = [x for x in xs if x is not None]
    if len(xs) < 2:
        return None
    m = sum(xs) / len(xs)
    var = sum((x - m) ** 2 for x in xs) / (len(xs) - 1)
    return math.sqrt(var / len(xs))


def wilson_interval(successes: int, n: int, z: float = 1.96) -> tuple[float, float] | None:
    """95% confidence interval for a success rate; behaves sensibly at 0/n and n/n."""
    if n == 0:
        return None
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return (max(0.0, centre - half), min(1.0, centre + half))


def dump_json(path: Path, obj) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(obj, indent=2, sort_keys=True, default=str) + "\n")


def count_code_lines(text: str, line_comment: str, block: tuple[str, str] | None = None) -> int:
    """Non-blank lines that are not wholly comments."""
    n = 0
    in_block = False
    for raw in text.splitlines():
        line = raw.strip()
        if block:
            if in_block:
                if block[1] in line:
                    in_block = False
                    line = line.split(block[1], 1)[1].strip()
                else:
                    continue
            if line.startswith(block[0]):
                if block[1] not in line[len(block[0]):]:
                    in_block = True
                    continue
                line = line.split(block[1], 1)[1].strip()
        if not line or line.startswith(line_comment):
            continue
        n += 1
    return n
