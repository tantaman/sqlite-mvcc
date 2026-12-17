"""Language adapters.

Each adapter knows how to:
  * lay out a workspace for the agent (starter stub, build.sh, docs),
  * build a solution the canonical way into out/libsolution.a (the grader never trusts
    the agent's build.sh: it copies src/ and builds it itself),
  * build an instrumented (sanitizer) variant when the language supports one,
  * report static metrics (lines of code, unsafe escape hatches, ...).

Every language links the same way: the C test or benchmark program plus
out/libsolution.a, so all languages are graded by the same C code.
"""

from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from . import tasks as T
from .util import CmdResult, copy_tree, count_code_lines, rm_rf, run, which, write

LINK_LIBS = ["-lm", "-lpthread", "-ldl"]


@dataclass
class Context:
    repo_root: Path
    eval_root: Path
    work_root: Path  # outside the repo: toolchain snapshot and agent workspaces
    harness_dir: Path
    bedrock_docs: str = "full"  # full | guide | none
    toolchain_dir: Path | None = None
    cc: str = "clang"
    extra_env: dict = field(default_factory=dict)


@dataclass
class BuildResult:
    ok: bool
    seconds: float
    log: str
    artifact: Path | None
    steps: list[CmdResult] = field(default_factory=list)


class Language:
    name = "base"
    display = "base"
    comment = "//"
    supports_sanitizers = False

    # -- toolchain --------------------------------------------------------------
    def available(self, ctx: Context) -> tuple[bool, str]:
        return True, ""

    def prepare_toolchain(self, ctx: Context) -> None:
        pass

    def env(self, ctx: Context) -> dict:
        e = dict(os.environ)
        e.update(ctx.extra_env)
        return e

    def toolchain_version(self, ctx: Context) -> str:
        return ""

    # -- workspace --------------------------------------------------------------
    def stub_files(self, task: T.Task, fns: list[T.Function]) -> dict[str, str]:
        raise NotImplementedError

    def build_commands(self, ctx: Context) -> list[str]:
        """Shell lines (run from the workspace root) that build out/libsolution.a."""
        raise NotImplementedError

    def doc_files(self, ctx: Context) -> dict[str, Path]:
        return {}

    def prompt_notes(self, ctx: Context) -> str:
        return ""

    # -- grading ----------------------------------------------------------------
    def source_files(self, src: Path) -> list[Path]:
        raise NotImplementedError

    def clean(self, root: Path) -> None:
        rm_rf(root / "out")

    def build(self, root: Path, ctx: Context, sanitize: str | bool = False, timeout: float = 600) -> BuildResult:
        """sanitize: False for the normal build, "address" (or True) or "thread" for an
        instrumented build. Only called with a sanitizer when supports_sanitizer() says so."""
        raise NotImplementedError

    def supports_sanitizer(self, kind: str) -> bool:
        return self.supports_sanitizers

    def static_metrics(self, src: Path) -> dict:
        files = self.source_files(src)
        text = "\n".join(p.read_text(errors="replace") for p in files)
        return {"files": len(files), "loc": self._loc(text), "bytes": len(text.encode())}

    def _loc(self, text: str) -> int:
        return count_code_lines(text, "//", ("/*", "*/"))

    # -- shared -----------------------------------------------------------------
    def _steps(self, steps: list[CmdResult], artifact: Path) -> BuildResult:
        ok = all(s.ok for s in steps) and artifact.exists()
        log = "\n".join(f"$ {' '.join(s.cmd)}\n{s.tail(6000)}" for s in steps)
        return BuildResult(ok, sum(s.seconds for s in steps), log, artifact if ok else None, steps)


class CLang(Language):
    name = "c"
    display = "C (clang -O3)"
    comment = "//"
    supports_sanitizers = True

    def toolchain_version(self, ctx):
        r = run([ctx.cc, "--version"])
        return r.stdout.splitlines()[0] if r.ok else ""

    def stub_files(self, task, fns):
        return {"src/solution.c": T.render_c_stub(task, fns)}

    def build_commands(self, ctx):
        return [
            "rm -rf out && mkdir -p out",
            'for f in src/*.c; do clang -O3 -std=c11 -Wall -Wextra -I. -c "$f" -o "out/$(basename "${f%.c}").o" || exit 1; done',
            "ar rcs out/libsolution.a out/*.o",
        ]

    def prompt_notes(self, ctx):
        return (
            "Write C11 in `src/` (every `src/*.c` file is compiled with `clang -O3 -std=c11`, "
            "include `api.h` from the workspace root). Only the C standard library is available."
        )

    def source_files(self, src):
        return sorted(list(src.glob("*.c")) + list(src.glob("*.h")))

    def build(self, root, ctx, sanitize=False, timeout=600):
        out = root / "out"
        rm_rf(out)
        out.mkdir(parents=True)
        if sanitize == "thread":
            flags = ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=thread"]
        elif sanitize:
            flags = ["-O1", "-g", "-fno-omit-frame-pointer", "-fsanitize=address,undefined"]
        else:
            flags = ["-O3"]
        steps = []
        objs = []
        for c in sorted((root / "src").glob("*.c")):
            o = out / (c.stem + ".o")
            r = run([ctx.cc, *flags, "-std=c11", "-Wall", "-Wextra", f"-I{root}", "-c", str(c), "-o", str(o)],
                    cwd=root, env=self.env(ctx), timeout=timeout)
            steps.append(r)
            if not r.ok:
                return self._steps(steps, out / "libsolution.a")
            objs.append(str(o))
        if not objs:
            return BuildResult(False, 0.0, "no src/*.c files", None, steps)
        steps.append(run(["ar", "rcs", str(out / "libsolution.a"), *objs], cwd=root))
        return self._steps(steps, out / "libsolution.a")

    def static_metrics(self, src):
        m = super().static_metrics(src)
        text = "\n".join(p.read_text(errors="replace") for p in self.source_files(src))
        m["unsafe_blocks"] = None  # all of C is unchecked
        m["uses_intrinsics"] = bool(re.search(r"#include\s*<(immintrin|x86intrin|arm_neon)\.h>", text))
        return m


class Rust(Language):
    name = "rust"
    display = "Rust (rustc -C opt-level=3)"
    comment = "//"

    def available(self, ctx):
        return (which("rustc") is not None, "rustc not found")

    def toolchain_version(self, ctx):
        r = run(["rustc", "--version"])
        return r.stdout.strip() if r.ok else ""

    def stub_files(self, task, fns):
        return {"src/lib.rs": T.render_rust_stub(task, fns)}

    def build_commands(self, ctx):
        return [
            "rm -rf out && mkdir -p out",
            "rustc --edition 2021 --crate-type staticlib -C opt-level=3 -C panic=abort -o out/libsolution.a src/lib.rs",
        ]

    def prompt_notes(self, ctx):
        return (
            "Write Rust (edition 2021) with `src/lib.rs` as the crate root; other modules may live in "
            "`src/` and be declared with `mod`. It is built with plain `rustc` as a `staticlib` with "
            "`-C opt-level=3 -C panic=abort`. There is no Cargo and no crates: only `std` (and `core`)."
        )

    def source_files(self, src):
        return sorted(src.rglob("*.rs"))

    def build(self, root, ctx, sanitize=False, timeout=600):
        out = root / "out"
        rm_rf(out)
        out.mkdir(parents=True)
        art = out / "libsolution.a"
        r = run(["rustc", "--edition", "2021", "--crate-type", "staticlib", "-C", "opt-level=3",
                 "-C", "panic=abort", "-o", str(art), str(root / "src" / "lib.rs")],
                cwd=root, env=self.env(ctx), timeout=timeout)
        return self._steps([r], art)

    def static_metrics(self, src):
        m = super().static_metrics(src)
        text = "\n".join(p.read_text(errors="replace") for p in self.source_files(src))
        # The generated stub's raw-pointer-to-slice conversions are counted too, so compare
        # against the stub baseline in reports (each pointer parameter costs one block).
        m["unsafe_blocks"] = len(re.findall(r"\bunsafe\s*\{", text))
        m["unsafe_fns"] = len(re.findall(r"\bunsafe\s+(extern\s+\"C\"\s+)?fn\b", text))
        m["uses_intrinsics"] = "std::arch" in text or "core::arch" in text
        return m


class Bedrock(Language):
    name = "bedrock"
    display = "#lang bedrock (lang-maker)"
    comment = ";;"
    supports_sanitizers = True

    TOOLCHAIN_PARTS = ["bedrock", "db", "actor", "bin", "info.rkt"]

    def available(self, ctx):
        missing = [t for t in ("racket", "raco", "z3", "clang") if which(t) is None]
        return (not missing, f"missing: {', '.join(missing)}")

    def _lm(self, ctx) -> Path:
        return (ctx.toolchain_dir or ctx.repo_root) / "bin" / "lang-maker"

    def prepare_toolchain(self, ctx):
        """Snapshots the compiler outside the repo, so agents cannot wander into eval/."""
        snap = ctx.work_root / "toolchain" / "lang-maker"
        if not (snap / ".ready").exists():
            rm_rf(snap)
            snap.mkdir(parents=True)
            for part in self.TOOLCHAIN_PARTS:
                src = ctx.repo_root / part
                if src.is_dir():
                    copy_tree(src, snap / part, ignore=["compiled", "*.zo", "*.dep", ".bedrock-proof-cache.rktd"])
                elif src.exists():
                    write(snap / part, src.read_text())
            (snap / "bin" / "lang-maker").chmod(0o755)
            targets = [str(snap / "bedrock" / "compiler" / "driver.rkt"), str(snap / "bedrock" / "main.rkt"),
                       str(snap / "bedrock" / "unsafe.rkt")]
            targets += [str(p) for p in sorted((snap / "bedrock" / "std").glob("*.rkt"))]
            r = run([str(snap / "bin" / "lang-maker"), "make", *targets], timeout=1800)
            if not r.ok:
                raise RuntimeError(f"precompiling the bedrock toolchain failed:\n{r.tail()}")
            write(snap / ".ready", "")
        ctx.toolchain_dir = snap

    def toolchain_version(self, ctx):
        r1, r2 = run(["racket", "--version"]), run(["z3", "--version"])
        git = run(["git", "rev-parse", "--short", "HEAD"], cwd=ctx.repo_root)
        return f"lang-maker@{git.stdout.strip()}; {r1.stdout.strip()}; {r2.stdout.strip()}"

    def env(self, ctx):
        e = super().env(ctx)
        e["PATH"] = f"{self._lm(ctx).parent}{os.pathsep}{e.get('PATH', '')}"
        e.setdefault("RACKET", which("racket") or "racket")
        return e

    def stub_files(self, task, fns):
        return {"src/solution.rkt": T.render_bedrock_stub(task, fns)}

    def build_commands(self, ctx):
        lm = self._lm(ctx)
        return [
            "rm -rf out && mkdir -p out",
            f"{lm} build src/solution.rkt -o out/solution.o --audit out/solution.audit",
            "ar rcs out/libsolution.a out/solution.o",
        ]

    def doc_files(self, ctx):
        if ctx.bedrock_docs == "none":
            return {}
        files = {"docs/bedrock-guide.md": ctx.eval_root / "lang-guides" / "bedrock.md"}
        if ctx.bedrock_docs == "full":
            files["docs/design.md"] = ctx.repo_root / "e2e-design.md"
            files["docs/examples/packet.rkt"] = ctx.repo_root / "experiments" / "packet" / "packet.rkt"
            for p in sorted((ctx.repo_root / "bedrock" / "std").glob("*.rkt")):
                files[f"docs/std/{p.name}"] = p
        return files

    def prompt_notes(self, ctx):
        lm = self._lm(ctx)
        notes = (
            "Write `#lang bedrock` in `src/`, with `src/solution.rkt` as the entry module (other "
            "modules may live in `src/` and be pulled in with `(require \"other.rkt\")`). It is "
            f"built with `{lm} build src/solution.rkt -o out/solution.o`, which type-checks, proves "
            "every bounds/overflow obligation with Z3, and compiles to native code through LLVM. "
            "The standard library modules `bedrock/std/vec`, `bedrock/std/hashmap` and "
            "`bedrock/std/bytes-sugar` can be required. Do not use `--extra-c` or `import-c` to "
            "implement the task in C: the solution must be bedrock."
        )
        if ctx.bedrock_docs != "none":
            notes += (
                " This language is new and not in your training data: read `docs/bedrock-guide.md` "
                "first."
            )
            if ctx.bedrock_docs == "full":
                notes += (
                    " `docs/design.md` is the full language design, `docs/std/` holds the standard "
                    "library sources and `docs/examples/` a worked example."
                )
        return notes

    def source_files(self, src):
        return sorted(src.rglob("*.rkt"))

    def clean(self, root):
        super().clean(root)
        for d in (root / "src").rglob("compiled"):
            rm_rf(d)
        for f in (root / "src").rglob(".bedrock-proof-cache.rktd"):
            rm_rf(f)

    def build(self, root, ctx, sanitize=False, timeout=600):
        out = root / "out"
        rm_rf(out)
        out.mkdir(parents=True)
        o = out / "solution.o"
        cmd = [str(self._lm(ctx)), "build", str(root / "src" / "solution.rkt"), "-o", str(o),
               "--audit", str(out / "solution.audit")]
        if sanitize:
            # No -g: before the fix in llvm-emit.rkt, `--sanitize` with `-g` emitted invalid
            # LLVM IR (the attribute landed after the !dbg attachment). Toolchain snapshots
            # older than the fix still do, so -g stays off here.
            cmd += ["--sanitize", "thread" if sanitize == "thread" else "address", "-O1"]
        steps = [run(cmd, cwd=root, env=self.env(ctx), timeout=timeout)]
        if steps[-1].ok:
            steps.append(run(["ar", "rcs", str(out / "libsolution.a"), str(o)], cwd=root))
        return self._steps(steps, out / "libsolution.a")

    def _loc(self, text):
        return count_code_lines(text, ";", ("#|", "|#"))

    def static_metrics(self, src):
        m = super().static_metrics(src)
        text = "\n".join(p.read_text(errors="replace") for p in self.source_files(src))
        m["unsafe_blocks"] = len(re.findall(r"\(unsafe\b", text))
        m["requires_unsafe"] = "bedrock/unsafe" in text
        m["import_c"] = len(re.findall(r"\(import-c\b", text))
        m["uses_std"] = sorted(set(re.findall(r"bedrock/std/([a-z-]+)", text)))
        m["checked_arith_ops"] = len(re.findall(r"\((?:\+!|-!|\*!)\s", text))
        m["asserts"] = len(re.findall(r"\(assert\b", text))
        m["requires_clauses"] = len(re.findall(r"#:requires\b", text))
        return m


LANGUAGES: dict[str, Language] = {cls.name: cls() for cls in (Bedrock, CLang, Rust)}


def get_language(name: str) -> Language:
    if name not in LANGUAGES:
        raise SystemExit(f"unknown language {name!r}; known: {', '.join(LANGUAGES)}")
    return LANGUAGES[name]
