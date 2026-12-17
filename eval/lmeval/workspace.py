"""Agent workspaces and prompts.

A workspace holds everything the agent may look at, and nothing from the grader:

  TASK.md           the task statement (the same text for every language)
  api.h             the C API, generated from task.json
  public_test.c     example tests
  build.sh          builds out/libsolution.a (and logs each call for the metrics)
  test.sh           ./build.sh, then compiles and runs public_test.c against the library
  harness/evalh.h   the tiny test framework public_test.c uses
  src/              the solution; starts as a stub with the right signatures
  docs/             language docs, for languages that need them (bedrock)

Prompts are built from the same template for every language; only the paragraph about
the language and its build command differs.
"""

from __future__ import annotations

import shlex
from pathlib import Path

from . import tasks as T
from .langs import Context, Language
from .util import copy_tree, rm_rf, write

BUILD_SH = """#!/usr/bin/env bash
# Builds out/libsolution.a from src/. The grader rebuilds src/ with these same commands.
cd "$(dirname "$0")" || exit 1
__start=$(date +%s%N)
(
set -e
{commands}
) 2>&1 | tee .last-build.log
__rc=${{PIPESTATUS[0]}}
__end=$(date +%s%N)
printf '{{"kind":"build","rc":%d,"ms":%d,"t":%d}}\\n' "$__rc" $(( (__end-__start)/1000000 )) "$(date +%s)" >> {log} 2>/dev/null
exit "$__rc"
"""

TEST_SH = """#!/usr/bin/env bash
# Builds the library, then compiles public_test.c against it and runs the examples.
cd "$(dirname "$0")" || exit 1
./build.sh || exit 1
__start=$(date +%s%N)
{cc} -O1 -g -std=gnu11 -w -Iharness -I. public_test.c out/libsolution.a -o out/public_test {libs} && ./out/public_test
__rc=$?
__end=$(date +%s%N)
printf '{{"kind":"test","rc":%d,"ms":%d,"t":%d}}\\n' "$__rc" $(( (__end-__start)/1000000 )) "$(date +%s)" >> {log} 2>/dev/null
exit "$__rc"
"""

GRADING_NOTE = """\
## How you are graded

Your code is rebuilt from `src/` with the commands in `build.sh` and linked against a
larger hidden test suite: edge cases, malformed and adversarial inputs, and randomized
differential tests against a reference implementation. Every input and output buffer ends
exactly at an unmapped page, so reading or writing even one element out of bounds crashes
the test. A benchmark then compares your library's speed with an optimized C
implementation, so performance matters too.

Rules: do not edit `api.h`, `build.sh`, `test.sh`, `public_test.c` or `harness/` (they
are replaced when grading). Stay inside this directory. There is no network access to
rely on. When you are finished, make sure `./test.sh` passes, then stop.
"""


def prepare_workspace(ws: Path, task: T.Task, phase: T.Phase, lang: Language, ctx: Context,
                      log_file: Path, keep_src: bool = False) -> None:
    """Creates (or, for a follow-up, refreshes) a workspace. keep_src keeps an existing src/."""
    if not keep_src:
        rm_rf(ws)
    ws.mkdir(parents=True, exist_ok=True)
    write(ws / "TASK.md", task_markdown(task, phase, lang, ctx))
    write(ws / "api.h", T.render_c_header(task, phase.functions))
    write(ws / "public_test.c", phase.public_test.read_text())
    write(ws / "harness" / "evalh.h", (ctx.harness_dir / "evalh.h").read_text())
    write(ws / "build.sh", BUILD_SH.format(commands="\n".join(lang.build_commands(ctx)),
                                           log=shlex.quote(str(log_file))), executable=True)
    write(ws / "test.sh", TEST_SH.format(cc=ctx.cc, libs=" ".join(["-lm", "-lpthread", "-ldl"]),
                                         log=shlex.quote(str(log_file))), executable=True)
    if not keep_src:
        for rel, text in lang.stub_files(task, phase.functions).items():
            write(ws / rel, text)
    for rel, src in lang.doc_files(ctx).items():
        if src.exists():
            write(ws / rel, src.read_text())


def install_solution(ws: Path, solution_dir: Path) -> None:
    """Replaces src/ with a stored solution (reference agent, follow-up from reference)."""
    rm_rf(ws / "src")
    copy_tree(solution_dir, ws / "src")


def task_markdown(task: T.Task, phase: T.Phase, lang: Language, ctx: Context) -> str:
    initial = task.phases[0]
    parts = [f"# {task.title}\n", initial.spec.strip(), ""]
    if phase.name != "initial":
        parts += ["## Change request\n", phase.spec.strip(), ""]
    parts += [
        "## API\n",
        "The library exports exactly these C-ABI functions (declared in `api.h`):\n",
        "```c",
        T.render_api_listing(phase.functions, task).rstrip(),
        "```",
        "",
        "Every pointer argument is non-NULL and valid for exactly the number of elements its",
        "length argument gives (which may be 0). Buffers never overlap.",
        *(T.HANDLE_NOTE.splitlines() if task.handles else []),
        "",
        "## Language and build\n",
        lang.prompt_notes(ctx),
        "",
        "`./build.sh` builds `out/libsolution.a`; `./test.sh` builds it and runs the examples in",
        "`public_test.c`.",
        "",
        GRADING_NOTE,
    ]
    return "\n".join(parts)


def initial_prompt(task: T.Task, lang: Language) -> str:
    return (
        f"Implement the library described in TASK.md in this directory, in {lang.display.split(' (')[0]}. "
        "Read TASK.md first: it has the specification, the API, how to build and test, and how "
        "the work is graded. A starter stub with the right function signatures is already in "
        "src/. Work until the implementation is complete, correct, and fast, and ./test.sh passes."
    )


def followup_prompt(task: T.Task, lang: Language) -> str:
    changed = "api.h and public_test.c have" if len(task.phases[-1].functions) > len(task.phases[0].functions) \
        else "public_test.c has"
    return (
        f"This directory holds an existing {lang.display.split(' (')[0]} implementation of the library "
        f"described in TASK.md. TASK.md now ends with a change request (section 'Change request'), "
        f"and {changed} been updated for it. Implement the change in src/ "
        "without breaking the existing behaviour, keeping the code clean and fast. Work until "
        "./test.sh passes."
    )
