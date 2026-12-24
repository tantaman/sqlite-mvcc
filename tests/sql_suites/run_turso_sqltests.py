#!/usr/bin/env python3
"""
Differential runner for Turso/Limbo's SQLite conformance suite (.sqltest files)
against build/sql_eval_mvcc and build/sql_eval_sqlite3.

Usage:
  python3 tests/sql_suites/run_turso_sqltests.py [--dir PATH] [--jobs N]
                                                [--filter SUBSTR] [--verbose]
                                                [--max-files N]
"""

import argparse
import collections
import concurrent.futures
import glob
import os
import re
import select
import subprocess
import sys
import tempfile
import time

REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
DEFAULT_DIR = os.path.join(
    REPO_ROOT, "benchmarks", "upstream", "turso", "sqlite", "conformance", "sqlite-sqltests"
)
BRIDGE_MVCC = os.path.join(REPO_ROOT, "build", "sql_eval_mvcc")
BRIDGE_SQLITE = os.path.join(REPO_ROOT, "build", "sql_eval_sqlite3")


def unescape_bridge_line(s: str) -> str:
    # Reverse sb_append_escaped from sql_eval_bridge.c
    out = []
    i = 0
    n = len(s)
    while i < n:
        c = s[i]
        if c == "\\" and i + 1 < n:
            nxt = s[i + 1]
            if nxt == "\\":
                out.append("\\"); i += 2
            elif nxt == "n":
                out.append("\n"); i += 2
            elif nxt == "r":
                out.append("\r"); i += 2
            elif nxt == "t":
                out.append("\t"); i += 2
            elif nxt == "0":
                out.append("\x00"); i += 2
            elif nxt == "x" and i + 3 < n:
                try:
                    out.append(chr(int(s[i + 2 : i + 4], 16)))
                    i += 4
                except ValueError:
                    out.append(c); i += 1
            else:
                out.append(c); i += 1
        else:
            out.append(c); i += 1
    return "".join(out)


class BridgeClient:
    def __init__(self, binary: str, timeout: float = 15.0):
        self.binary = binary
        self.timeout = timeout
        self.proc = None
        self._start()

    def _start(self):
        self.close()
        self.proc = subprocess.Popen(
            [self.binary],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            cwd=tempfile.gettempdir(),
            bufsize=0,
        )

    def close(self):
        if self.proc is not None:
            try:
                if self.proc.poll() is None:
                    self.proc.stdin.write(b"QUIT\n")
                    self.proc.stdin.flush()
                    self.proc.wait(timeout=1.0)
            except Exception:
                try:
                    self.proc.kill()
                except Exception:
                    pass
            self.proc = None

    def _readline(self):
        ready, _, _ = select.select([self.proc.stdout], [], [], self.timeout)
        if not ready:
            try:
                self.proc.kill()
            except Exception:
                pass
            raise RuntimeError(f"TIMEOUT after {self.timeout}s")
        line = self.proc.stdout.readline()
        if not line:
            rc = self.proc.poll()
            raise RuntimeError(f"bridge crashed/EOF (rc={rc})")
        return line.decode("utf-8", errors="replace").rstrip("\r\n")

    def reset(self, path: str = ":memory:"):
        if self.proc is None or self.proc.poll() is not None:
            self._start()
        try:
            self.proc.stdin.write(f"RESET {path}\n".encode("utf-8"))
            self.proc.stdin.flush()
            hdr = self._readline()
            if not hdr.startswith("OK"):
                return False, hdr
            return True, ""
        except Exception as e:
            self._start()
            return False, str(e)

    def execute(self, sql: str, mode: str = "pipe"):
        if self.proc is None or self.proc.poll() is not None:
            self._start()
        raw = sql.encode("utf-8")
        try:
            self.proc.stdin.write(f"EXEC {mode} {len(raw)}\n".encode("ascii") + raw)
            self.proc.stdin.flush()
            hdr = self._readline()
            if hdr.startswith("OK "):
                nrows = int(hdr.split()[1])
                rows = [unescape_bridge_line(self._readline()) for _ in range(nrows)]
                return True, rows, ""
            elif hdr.startswith("ERR "):
                parts = hdr.split(" ", 2)
                err = unescape_bridge_line(parts[2]) if len(parts) > 2 else hdr
                return False, [], err
            else:
                self._start()
                return False, [], f"protocol desync: {hdr}"
        except Exception as e:
            self._start()
            return False, [], f"CRASH: {e}"


# ---------------------------------------------------------------------------
# Minimal, faithful parser for Turso .sqltest DSL
# ---------------------------------------------------------------------------

def expand_macros(text: str) -> str:
    # Handle {{expr_depth_limit}} and {{repeat:N:text}}
    MAX_DEPTH = 1000
    def eval_expr(expr: str) -> int:
        expr = expr.strip().replace("expr_depth_limit", str(MAX_DEPTH))
        m = re.match(r"^(\d+)(?:\s*([+-])\s*(\d+))?$", expr)
        if not m:
            return 10
        v = int(m.group(1))
        if m.group(2) == "+":
            v += int(m.group(3))
        elif m.group(2) == "-":
            v -= int(m.group(3))
        return max(0, v)

    text = text.replace("{{expr_depth_limit}}", str(MAX_DEPTH))
    while "{{repeat:" in text:
        m = re.search(r"\{\{repeat:([^:}]+):([^}]*)\}\}", text)
        if not m:
            break
        cnt = eval_expr(m.group(1))
        rep = m.group(2) * cnt
        text = text[: m.start()] + rep + text[m.end() :]
    return text


def dedent_block(lines):
    # Strip leading/trailing completely blank lines, then common leading indent
    while lines and lines[0].strip() == "":
        lines = lines[1:]
    while lines and lines[-1].strip() == "":
        lines = lines[:-1]
    if not lines:
        return []
    indents = [len(l) - len(l.lstrip(" \t")) for l in lines if l.strip() != ""]
    min_ind = min(indents) if indents else 0
    return [l[min_ind:] if len(l) >= min_ind else l.lstrip() for l in lines]


def parse_sqltest_file(path: str):
    with open(path, "r", encoding="utf-8", errors="replace") as f:
        src = f.read()

    lines = src.splitlines()
    n = len(lines)
    i = 0

    databases = []
    skip_file = False
    requires_file = []
    setups = {}
    tests = []

    pending_setups = []
    pending_skip = False
    pending_backend = None
    pending_requires = []

    def read_brace_block(start_idx: int):
        # lines[start_idx] ends with '{'
        block_lines = []
        j = start_idx + 1
        while j < n:
            if lines[j].strip() == "}":
                return block_lines, j + 1
            block_lines.append(lines[j])
            j += 1
        return block_lines, j

    while i < n:
        raw = lines[i]
        s = raw.strip()
        if not s or s.startswith("#"):
            i += 1
            continue

        if s.startswith("@database "):
            databases.append(s[len("@database ") :].strip())
            i += 1
            continue
        if s.startswith("@skip-file"):
            if s.startswith("@skip-file-if "):
                cond = s.split()[1]
                if cond in ("sqlite", "mvcc"):
                    skip_file = True
            else:
                skip_file = True
            i += 1
            continue
        if s.startswith("@requires-file "):
            parts = s.split()
            if len(parts) >= 2:
                requires_file.append(parts[1])
            i += 1
            continue
        if s.startswith("@setup "):
            pending_setups.append(s.split()[1])
            i += 1
            continue
        if s.startswith("@skip-if "):
            parts = s.split()
            if len(parts) >= 2 and parts[1] in ("sqlite", "mvcc"):
                pending_skip = True
            i += 1
            continue
        if s.startswith("@skip ") or s == "@skip":
            pending_skip = True
            i += 1
            continue
        if s.startswith("@backend "):
            parts = s.split()
            if len(parts) >= 2:
                pending_backend = parts[1]
            i += 1
            continue
        if s.startswith("@requires "):
            parts = s.split()
            if len(parts) >= 2:
                pending_requires.append(parts[1])
            i += 1
            continue
        if s.startswith("@"):
            # Other decorators (@cross-check-integrity, @verify-*, @compat-gap, @sqlstate)
            i += 1
            continue

        m_setup = re.match(r"^setup\s+([A-Za-z0-9_-]+)\s*\{\s*$", s)
        if m_setup:
            name = m_setup.group(1)
            blk, i = read_brace_block(i)
            if pending_backend in (None, "sqlite", "cli"):
                setups[name] = expand_macros("\n".join(dedent_block(blk)))
            pending_backend = None
            continue

        m_snap = re.match(r"^snapshot(?:-eqp)?\s+\S+\s*\{\s*$", s)
        if m_snap:
            _, i = read_brace_block(i)
            pending_setups = []
            pending_skip = False
            pending_backend = None
            pending_requires = []
            continue

        m_test = re.match(r"^test\s+([A-Za-z0-9_.:/-]+)\s*\{\s*$", s)
        if m_test:
            tname = m_test.group(1)
            tline = i + 1
            sql_blk, i = read_brace_block(i)
            sql_text = expand_macros("\n".join(dedent_block(sql_blk)))

            # Parse one or more expect blocks following the test
            expect_kind = "exact"
            expect_lines = []
            has_expect = False
            while i < n:
                es = lines[i].strip()
                if not es or es.startswith("#") or es.startswith("@sqlstate"):
                    i += 1
                    continue
                m_exp = re.match(r"^expect(?:\s+(@\S+))?(?:\s+(error|pattern|unordered|raw))?\s*\{\s*$", es)
                if not m_exp:
                    break
                target_be = m_exp.group(1)
                mod = m_exp.group(2) or "exact"
                eblk, i = read_brace_block(i)
                # Use default (no @backend) or @sqlite expect block
                if target_be is None or target_be == "@sqlite":
                    expect_kind = mod
                    expect_lines = [expand_macros(l) for l in dedent_block(eblk)]
                    has_expect = True
                continue

            if has_expect:
                tests.append(
                    {
                        "name": tname,
                        "line": tline,
                        "setups": list(pending_setups),
                        "skip": pending_skip or skip_file,
                        "backend": pending_backend,
                        "requires": list(requires_file) + list(pending_requires),
                        "sql": sql_text,
                        "expect_kind": expect_kind,
                        "expect_lines": expect_lines,
                    }
                )
            pending_setups = []
            pending_skip = False
            pending_backend = None
            pending_requires = []
            continue

        i += 1

    return {
        "path": path,
        "databases": databases,
        "setups": setups,
        "tests": tests,
    }


def match_expect(ok: bool, rows, err: str, kind: str, exp_lines) -> bool:
    if kind == "error":
        return not ok
    if not ok:
        return False
    if kind == "unordered":
        return sorted(rows) == sorted(exp_lines)
    if kind == "pattern":
        joined = "\n".join(rows)
        pat = "\n".join(exp_lines)
        try:
            return re.search(pat, joined) is not None
        except re.error:
            return rows == exp_lines
    return rows == exp_lines


def run_file_batch(files, worker_id: int):
    mvcc = BridgeClient(BRIDGE_MVCC)
    sq = BridgeClient(BRIDGE_SQLITE)
    tmp_mvcc = os.path.join(tempfile.gettempdir(), f"turso_mvcc_{os.getpid()}_{worker_id}.db")
    tmp_sq = os.path.join(tempfile.gettempdir(), f"turso_sq_{os.getpid()}_{worker_id}.db")

    stats = {
        "files_run": 0,
        "files_skipped": 0,
        "tests_passed": 0,
        "tests_failed_diff": 0,     # sqlite3 passed/matched, mvcc failed/differed
        "tests_both_failed": 0,     # both failed/differed from turso expect
        "tests_skipped": 0,
        "crashes": 0,
        "failures": [],             # (relpath, test_name, line, category, detail, sql_snip)
    }

    UNSUPPORTED_REQUIRES = {"materialized_views", "custom_types", "encryption", "fts", "rtree"}

    def cleanup_tmp(p):
        for suf in ("", "-shm", ".shm", "-wal", "-journal"):
            try:
                os.unlink(p + suf)
            except FileNotFoundError:
                pass

    try:
        for path in files:
            parsed = parse_sqltest_file(path)
            dbs = parsed["databases"]
            # Only run self-contained :memory: / :temp: files
            writable_dbs = [d for d in dbs if d in (":memory:", ":temp:")]
            if not writable_dbs or not parsed["tests"]:
                stats["files_skipped"] += 1
                continue

            stats["files_run"] += 1
            use_temp = ":memory:" not in writable_dbs

            for t in parsed["tests"]:
                if t["skip"] or (t["backend"] not in (None, "sqlite", "cli")):
                    stats["tests_skipped"] += 1
                    continue
                if any(r in UNSUPPORTED_REQUIRES for r in t["requires"]):
                    stats["tests_skipped"] += 1
                    continue

                full_sql_parts = []
                missing_setup = False
                for sname in t["setups"]:
                    if sname in parsed["setups"]:
                        full_sql_parts.append(parsed["setups"][sname])
                    else:
                        missing_setup = True
                if missing_setup:
                    stats["tests_skipped"] += 1
                    continue
                full_sql_parts.append(t["sql"])
                full_sql = "\n".join(full_sql_parts)

                # Reset both engines
                if use_temp:
                    cleanup_tmp(tmp_mvcc)
                    cleanup_tmp(tmp_sq)
                    mvcc.reset(tmp_mvcc)
                    sq.reset(tmp_sq)
                else:
                    mvcc.reset(":memory:")
                    sq.reset(":memory:")

                m_ok, m_rows, m_err = mvcc.execute(full_sql, "pipe")
                s_ok, s_rows, s_err = sq.execute(full_sql, "pipe")

                if "CRASH:" in m_err:
                    stats["crashes"] += 1

                # Differential check: first compare against expect, then compare engines directly
                kind = t["expect_kind"]
                exp = t["expect_lines"]
                m_match = match_expect(m_ok, m_rows, m_err, kind, exp)
                s_match = match_expect(s_ok, s_rows, s_err, kind, exp)

                # If both agree identically (or both satisfy expect), pass!
                if m_match:
                    stats["tests_passed"] += 1
                elif not s_match:
                    # Stock SQLite 3.54.1 ALSO didn't match Turso's expect -> check if mvcc == sqlite3
                    if m_ok == s_ok and (not m_ok or (sorted(m_rows) == sorted(s_rows) if kind == "unordered" else m_rows == s_rows)):
                        stats["tests_passed"] += 1
                    else:
                        stats["tests_both_failed"] += 1
                else:
                    # Stock SQLite passed, MVCC differed -> real compatibility gap!
                    stats["tests_failed_diff"] += 1
                    if "CRASH:" in m_err:
                        cat = "crash"
                        detail = m_err[:120]
                    elif kind == "error" and m_ok:
                        cat = "unexpected_ok"
                        detail = f"expected error (sqlite3 err: {s_err[:80]}), mvcc returned OK ({len(m_rows)} rows)"
                    elif not m_ok:
                        clean_err = re.sub(r"line \d+", "", m_err)[:90]
                        cat = f"mvcc_err: {clean_err}"
                        detail = m_err[:140]
                    else:
                        cat = "result_mismatch"
                        m_snip = "|".join(m_rows[:2])[:80]
                        s_snip = "|".join(s_rows[:2])[:80]
                        detail = f"mvcc({len(m_rows)} rows)={m_snip!r} vs sqlite3({len(s_rows)} rows)={s_snip!r}"
                    snip = " ".join(t["sql"].split())[:160]
                    stats["failures"].append((path, t["name"], t["line"], cat, detail, snip))
    finally:
        mvcc.close()
        sq.close()
        cleanup_tmp(tmp_mvcc)
        cleanup_tmp(tmp_sq)

    return stats


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--dir", default=DEFAULT_DIR)
    ap.add_argument("--jobs", type=int, default=min(os.cpu_count() or 4, 8))
    ap.add_argument("--filter", default="")
    ap.add_argument("--max-files", type=int, default=0)
    ap.add_argument("--verbose", action="store_true")
    args = ap.parse_args()

    if not os.path.isdir(args.dir):
        sys.exit(f"Missing {args.dir}. Run: bash tests/sql_suites/fetch_upstream.sh turso")
    for b in (BRIDGE_MVCC, BRIDGE_SQLITE):
        if not os.path.isfile(b):
            sys.exit(f"Missing {b}. Build sql_eval_bridge first.")

    files = sorted(glob.glob(os.path.join(args.dir, "**", "*.sqltest"), recursive=True))
    # Skip snapshot_tests (they test VDBE bytecode snapshots)
    files = [f for f in files if "/snapshot_tests/" not in f and "/snapshots/" not in f]
    if args.filter:
        files = [f for f in files if args.filter in f]
    if args.max_files > 0:
        files = files[: args.max_files]

    t0 = time.monotonic()
    print(f"=== Turso SQLite Conformance Suite: {len(files)} .sqltest files, jobs={args.jobs} ===")

    chunks = [files[i :: args.jobs] for i in range(args.jobs)]
    chunks = [c for c in chunks if c]

    agg = {
        "files_run": 0,
        "files_skipped": 0,
        "tests_passed": 0,
        "tests_failed_diff": 0,
        "tests_both_failed": 0,
        "tests_skipped": 0,
        "crashes": 0,
        "failures": [],
    }
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(chunks)) as ex:
        futs = [ex.submit(run_file_batch, ch, idx) for idx, ch in enumerate(chunks)]
        for fut in concurrent.futures.as_completed(futs):
            st = fut.result()
            for k in ("files_run", "files_skipped", "tests_passed", "tests_failed_diff", "tests_both_failed", "tests_skipped", "crashes"):
                agg[k] += st[k]
            agg["failures"].extend(st["failures"])

    agg["failures"].sort()
    wall = time.monotonic() - t0

    # Categorize failure buckets
    buckets = collections.Counter()
    examples = {}
    for path, tname, line, cat, detail, snip in agg["failures"]:
        # Normalize bucket key
        bkey = re.sub(r"'[^']*'", "'...'", cat)
        buckets[bkey] += 1
        if bkey not in examples:
            rel = os.path.relpath(path, args.dir)
            examples[bkey] = (rel, tname, line, detail, snip)

    if buckets:
        print(f"\n--- Top Failure Categories (where stock SQLite 3.54.1 passed, MVCC differed) ---")
        for bkey, cnt in buckets.most_common(30):
            rel, tname, line, detail, snip = examples[bkey]
            print(f"  {cnt:4d} x {bkey}")
            print(f"         ex: {rel}:{line} [{tname}] -> {detail}")
            if args.verbose:
                print(f"         sql: {snip}")

    tot_eval = agg["tests_passed"] + agg["tests_failed_diff"]
    pct = (100.0 * agg["tests_passed"] / tot_eval) if tot_eval else 100.0
    print("\n======================================================================")
    print(f"TURSO CONFORMANCE SUMMARY ({wall:.2f}s):")
    print(f"  Files   : {agg['files_run']} run, {agg['files_skipped']} skipped (readonly/empty)")
    print(f"  Tests   : {agg['tests_passed']:,} / {tot_eval:,} passed ({pct:.2f}%), {agg['tests_failed_diff']:,} mvcc-only diffs, {agg['tests_both_failed']} both-differ, {agg['tests_skipped']} skipped")
    print(f"  Crashes : {agg['crashes']}")
    print("======================================================================")
    return 0 if (agg["tests_failed_diff"] == 0 and agg["crashes"] == 0) else 1


if __name__ == "__main__":
    sys.exit(main())
