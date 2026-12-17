"""Task loading and C-ABI code generation.

A task lives in eval/tasks/<id>/ and holds:

  task.json            metadata, the API (language-neutral signatures), budgets, follow-up API
  spec.md              the task statement given to the agent (language-neutral)
  public_test.c        example tests the agent can see and run (./test.sh)
  hidden_test.c        the grader's tests (never copied into a workspace)
  bench.c              the grader's benchmark (never copied into a workspace)
  reference.c          a trusted, simple implementation with ref_-prefixed names, used as
                       the oracle for randomized differential tests
  solutions/<lang>/    reference solutions per language: they prove the task is solvable
                       in that language and validate the graders (never shown to agents)
  followup/            optional maintenance phase: spec.md, public_test.c, hidden_test.c,
                       reference.c additions and solutions/<lang>/

The API is described once in task.json and rendered into a C header, and into starter
stubs for every language, so each language starts from the same signatures.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path

SCALARS = {
    # name: (C type, Rust type, bedrock type, zero literal for C, Rust, bedrock)
    "u8": ("uint8_t", "u8", "u8", "0", "0", "0"),
    "u16": ("uint16_t", "u16", "u16", "0", "0", "0"),
    "u32": ("uint32_t", "u32", "u32", "0", "0", "0"),
    "u64": ("uint64_t", "u64", "u64", "0", "0", "0"),
    "i8": ("int8_t", "i8", "i8", "0", "0", "0"),
    "i16": ("int16_t", "i16", "i16", "0", "0", "0"),
    "i32": ("int32_t", "i32", "i32", "0", "0", "0"),
    "i64": ("int64_t", "i64", "i64", "0", "0", "0"),
    "f64": ("double", "f64", "f64", "0.0", "0.0", "0.0"),
    "bool": ("bool", "bool", "bool", "false", "false", "#f"),
}


HANDLE_MODES = ("ref", "mut", "own")  # parameter modes for opaque handles


@dataclass
class Param:
    name: str
    # A scalar name; "in:<scalar>" / "out:<scalar>" for a pointer to `len` elements; or, for an
    # opaque handle declared in task.json's "handles", "ref:<H>" (shared: may be used by several
    # threads at once), "mut:<H>" (exclusive) or "own:<H>" (consumed: the call frees it).
    type: str
    len: str | None = None  # for pointers: the name of the u64 parameter holding the element count

    @property
    def is_handle(self) -> bool:
        return self.type.split(":", 1)[0] in HANDLE_MODES

    @property
    def is_ptr(self) -> bool:
        return ":" in self.type and not self.is_handle

    @property
    def mode(self) -> str:
        return self.type.split(":", 1)[0] if ":" in self.type else "value"

    @property
    def elem(self) -> str:
        return self.type.split(":", 1)[1] if ":" in self.type else self.type


@dataclass
class Function:
    name: str
    ret: str  # a scalar name, "void", or "new:<H>" (returns a new handle)
    params: list[Param]
    doc: str = ""

    @property
    def ret_handle(self) -> str | None:
        return self.ret.split(":", 1)[1] if self.ret.startswith("new:") else None


@dataclass
class Handle:
    name: str
    doc: str = ""


@dataclass
class Phase:
    """One phase of a task: the initial build, or the follow-up change request."""

    name: str  # "initial" or "followup"
    dir: Path  # where spec.md / public_test.c / hidden_test.c / solutions live
    functions: list[Function]  # the complete API for this phase
    spec: str
    public_test: Path
    hidden_tests: list[Path]  # graded suites; the follow-up re-runs the initial suite too
    reference_c: list[Path]


@dataclass
class Task:
    id: str
    dir: Path
    meta: dict
    phases: list[Phase] = field(default_factory=list)
    handles: list[Handle] = field(default_factory=list)

    @property
    def sanitizers(self) -> list[str]:
        """Sanitizer passes: "address" (ASan+UBSan+LSan) always, "thread" (TSan) on request."""
        return self.meta.get("sanitizers", ["address"])

    @property
    def title(self) -> str:
        return self.meta.get("title", self.id)

    @property
    def difficulty(self) -> str:
        return self.meta.get("difficulty", "medium")

    @property
    def bench(self) -> Path | None:
        p = self.dir / "bench.c"
        return p if p.exists() else None

    def phase(self, name: str) -> Phase | None:
        for p in self.phases:
            if p.name == name:
                return p
        return None


def _parse_functions(items: list[dict], handles: set[str] = frozenset()) -> list[Function]:
    out = []
    for f in items:
        params = [Param(p["name"], p["type"], p.get("len")) for p in f["params"]]
        names = {p.name for p in params}
        for p in params:
            if p.is_handle:
                if p.elem not in handles:
                    raise ValueError(f"{f['name']}: unknown handle type in {p.type}")
            elif p.is_ptr:
                if p.mode not in ("in", "out"):
                    raise ValueError(f"{f['name']}: bad pointer mode in {p.type}")
                if p.elem not in SCALARS:
                    raise ValueError(f"{f['name']}: bad element type {p.elem}")
                if not p.len or p.len not in names:
                    raise ValueError(f"{f['name']}: pointer {p.name} needs `len` naming a parameter")
            elif p.type not in SCALARS:
                raise ValueError(f"{f['name']}: bad type {p.type}")
        ret = f["ret"]
        if not (ret in SCALARS or ret == "void" or (ret.startswith("new:") and ret[4:] in handles)):
            raise ValueError(f"{f['name']}: bad return type {ret}")
        out.append(Function(f["name"], f["ret"], params, f.get("doc", "")))
    return out


def load_task(task_dir: Path) -> Task:
    meta = json.loads((task_dir / "task.json").read_text())
    task = Task(id=meta.get("id", task_dir.name), dir=task_dir, meta=meta)
    task.handles = [Handle(h["name"], h.get("doc", "")) for h in meta.get("handles", [])]
    hnames = {h.name for h in task.handles}
    initial_fns = _parse_functions(meta["api"], hnames)
    task.phases.append(
        Phase(
            name="initial",
            dir=task_dir,
            functions=initial_fns,
            spec=(task_dir / "spec.md").read_text(),
            public_test=task_dir / "public_test.c",
            hidden_tests=[task_dir / "hidden_test.c"],
            reference_c=[task_dir / "reference.c"],
        )
    )
    fu = task_dir / "followup"
    if fu.is_dir() and "followup_api" in meta:
        added = _parse_functions(meta["followup_api"], hnames)
        task.phases.append(
            Phase(
                name="followup",
                dir=fu,
                functions=initial_fns + added,
                spec=(fu / "spec.md").read_text(),
                public_test=fu / "public_test.c",
                hidden_tests=[task_dir / "hidden_test.c", fu / "hidden_test.c"],
                reference_c=[task_dir / "reference.c", fu / "reference.c"],
            )
        )
    return task


def load_tasks(tasks_root: Path, only: list[str] | None = None) -> list[Task]:
    tasks = []
    for d in sorted(tasks_root.iterdir()):
        if (d / "task.json").exists() and (not only or d.name in only):
            tasks.append(load_task(d))
    if only:
        missing = set(only) - {t.id for t in tasks}
        if missing:
            raise SystemExit(f"unknown task(s): {', '.join(sorted(missing))}")
    return tasks


# ---------------------------------------------------------------------------
# Rendering
# ---------------------------------------------------------------------------


def _c_param(p: Param) -> str:
    if p.is_handle:
        return f"{p.elem} *{p.name}"
    ct = SCALARS[p.elem][0]
    if p.mode == "in":
        return f"const {ct} *{p.name}"
    if p.mode == "out":
        return f"{ct} *{p.name}"
    return f"{ct} {p.name}"


def _c_ret(f: Function) -> str:
    if f.ret_handle:
        return f"{f.ret_handle} *"
    if f.ret == "void":
        return "void "
    return SCALARS[f.ret][0] + " "


def c_signature(f: Function) -> str:
    return f"{_c_ret(f)}{f.name}({', '.join(_c_param(p) for p in f.params) or 'void'})"


def _c_handle_decls(task: Task) -> list[str]:
    lines = []
    for h in task.handles:
        if h.doc:
            for dl in h.doc.strip().splitlines():
                lines.append(f"/* {dl} */" if dl.strip() else "")
        lines.append(f"typedef struct {h.name} {h.name};")
        lines.append("")
    return lines


HANDLE_NOTE = (
    "A handle argument is always a live handle: one returned by the function that creates it\n"
    "and not yet passed to the function that frees it."
)


def render_c_header(task: Task, functions: list[Function]) -> str:
    guard = f"EVAL_{task.id.upper().replace('-', '_')}_API_H"
    lines = [
        f"/* API for eval task `{task.id}`. Generated from task.json: do not edit. */",
        f"#ifndef {guard}",
        f"#define {guard}",
        "#include <stdint.h>",
        "#include <stdbool.h>",
        "",
        "/* Every pointer argument is non-NULL and valid for exactly the number of elements",
        "   given by its length argument (it may be 0). Buffers never overlap. */",
        "",
    ]
    if task.handles:
        lines += ["/* " + "\n   ".join(HANDLE_NOTE.splitlines()) + " */", ""]
        lines += _c_handle_decls(task)
    for f in functions:
        if f.doc:
            for dl in f.doc.strip().splitlines():
                lines.append(f"/* {dl} */" if dl.strip() else "")
        lines.append(c_signature(f) + ";")
        lines.append("")
    lines.append(f"#endif /* {guard} */")
    return "\n".join(lines) + "\n"


def render_c_stub(task: Task, functions: list[Function]) -> str:
    out = ['#include "api.h"', ""]
    if task.handles:
        out += ["#include <stdlib.h>", ""]
    out += ["/* Replace these stubs with your implementation. */", ""]
    for h in task.handles:
        out += [f"struct {h.name} {{", "    int placeholder;", "};", ""]
    for f in functions:
        out.append(c_signature(f) + " {")
        for p in f.params:
            if p.is_handle and p.mode == "own":
                out.append(f"    free({p.name});")
            else:
                out.append(f"    (void){p.name};")
        if f.ret_handle:
            out.append(f"    return calloc(1, sizeof({f.ret_handle}));")
        elif f.ret != "void":
            out.append(f"    return {SCALARS[f.ret][3]};")
        out.append("}")
        out.append("")
    return "\n".join(out)


RUST_KEYWORDS = {
    "as", "break", "const", "continue", "crate", "else", "enum", "extern", "false", "fn", "for", "if",
    "impl", "in", "let", "loop", "match", "mod", "move", "mut", "pub", "ref", "return", "self", "Self",
    "static", "struct", "super", "trait", "true", "type", "unsafe", "use", "where", "while", "async",
    "await", "dyn", "abstract", "become", "box", "do", "final", "macro", "override", "priv", "typeof",
    "unsized", "virtual", "yield", "try", "gen",
}


def _rs(name: str) -> str:
    return f"r#{name}" if name in RUST_KEYWORDS else name


def render_rust_stub(task: Task, functions: list[Function]) -> str:
    out = [
        "// Replace these stubs with your implementation.",
        "// Built with: rustc --edition 2021 --crate-type staticlib -C opt-level=3 -C panic=abort src/lib.rs",
        "// Only the standard library is available (no crates).",
        "",
    ]
    for h in task.handles:
        out += [f"pub struct {h.name} {{", "    placeholder: u64,", "}", ""]
    for f in functions:
        params = []
        for p in f.params:
            n = _rs(p.name)
            if p.is_handle:
                params.append(f"{n}: *{'const' if p.mode == 'ref' else 'mut'} {p.elem}")
                continue
            rt = SCALARS[p.elem][1]
            if p.mode == "in":
                params.append(f"{n}: *const {rt}")
            elif p.mode == "out":
                params.append(f"{n}: *mut {rt}")
            else:
                params.append(f"{n}: {rt}")
        if f.ret_handle:
            ret = f" -> *mut {f.ret_handle}"
        elif f.ret == "void":
            ret = ""
        else:
            ret = f" -> {SCALARS[f.ret][1]}"
        out.append("#[no_mangle]")
        out.append(f"pub extern \"C\" fn {f.name}({', '.join(params)}){ret} {{")
        for p in f.params:
            n, ln = _rs(p.name), _rs(p.len or "")
            if p.is_handle:
                if p.mode == "ref":
                    out.append(f"    let {n}: &{p.elem} = unsafe {{ &*{n} }};")
                elif p.mode == "mut":
                    out.append(f"    let {n}: &mut {p.elem} = unsafe {{ &mut *{n} }};")
                else:
                    out.append(f"    let {n}: Box<{p.elem}> = unsafe {{ Box::from_raw({n}) }};")
                continue
            rt = SCALARS[p.elem][1]
            if p.mode == "in":
                out.append(f"    let {n}: &[{rt}] = unsafe {{ std::slice::from_raw_parts({n}, {ln} as usize) }};")
            elif p.mode == "out":
                out.append(f"    let {n}: &mut [{rt}] = unsafe {{ std::slice::from_raw_parts_mut({n}, {ln} as usize) }};")
        used = [_rs(p.name) for p in f.params if not (p.is_handle and p.mode == "own")]
        if len(used) == 1:
            out.append(f"    let _ = {used[0]};")
        elif used:
            out.append(f"    let _ = ({', '.join(used)});")
        for p in f.params:
            if p.is_handle and p.mode == "own":
                out.append(f"    drop({_rs(p.name)});")
        if f.ret_handle:
            out.append(f"    Box::into_raw(Box::new({f.ret_handle} {{ placeholder: 0 }}))")
        elif f.ret != "void":
            out.append(f"    {SCALARS[f.ret][4]}")
        out.append("}")
        out.append("")
    return "\n".join(out)


def bedrock_signature(f: Function) -> str:
    params = []
    for p in f.params:
        if p.is_handle:
            wrap = {"ref": "Ref", "mut": "Mut", "own": "Box"}[p.mode]
            params.append(f"[{p.name} : ({wrap} {p.elem})]")
            continue
        bt = SCALARS[p.elem][2]
        if p.mode == "in":
            params.append(f"[{p.name} : (Ref (Slice {bt} {p.len}))]")
        elif p.mode == "out":
            params.append(f"[{p.name} : (Mut (Slice {bt} {p.len}))]")
        else:
            params.append(f"[{p.name} : {bt}]")
    if f.ret_handle:
        ret = f"(Box {f.ret_handle})"
    elif f.ret == "void":
        ret = "Unit"
    else:
        ret = SCALARS[f.ret][2]
    return f"(export-c ({f.name} {' '.join(params)}) -> {ret}"


def render_bedrock_stub(task: Task, functions: list[Function]) -> str:
    out = [
        "#lang bedrock",
        "",
        ";; Replace these stubs with your implementation. See docs/bedrock-guide.md.",
        ";; Built with: lang-maker build src/solution.rkt -o out/solution.o",
        "",
    ]
    for h in task.handles:
        out += [f"(define-struct {h.name} #:layout c", "  [placeholder : u64])", ""]
    for f in functions:
        out.append(bedrock_signature(f))
        if f.ret_handle:
            out.append(f"  (box-new ({f.ret_handle} 0)))")
        elif f.ret == "void":
            out.append("  (void))")
        else:
            out.append(f"  {SCALARS[f.ret][5]})")
        out.append("")
    return "\n".join(out)


def render_api_listing(functions: list[Function], task: Task | None = None) -> str:
    """The API section of the prompt: C prototypes with their documentation."""
    lines = _c_handle_decls(task) if task is not None else []
    for f in functions:
        lines.append(c_signature(f) + ";")
        if f.doc:
            for dl in f.doc.strip().splitlines():
                lines.append("    " + dl)
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"
