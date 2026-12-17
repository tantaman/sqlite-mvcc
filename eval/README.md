# lmeval: does bedrock help an LLM write better code?

This directory is an evaluation harness. It gives a coding agent the same small systems
programming tasks in **bedrock** (this repository's `#lang bedrock`), **C** and **Rust**, then
grades what it produces on the same hidden tests and benchmarks. It answers:

| Question | Measured by |
|---|---|
| Can it do it? | solve rate (all hidden tests pass), build rate, partial pass rate |
| Is it correct? | hidden-test pass rate; memory faults at guard pages; ASan/UBSan/LSan errors and leaks; panics, timeouts |
| Is it fast? | median ns/call against an optimized C reference, interleaved runs, geometric mean |
| Is it fast to compile? | cold build time (median of clean builds); incremental rebuild after a one-line change |
| What did it cost? | agent turns, tool calls, builds, failed builds, time to the first passing `./test.sh`, time waiting on builds, tokens, dollars, wall time |
| Is it maintainable? | a follow-up change request in a fresh session on the agent's own code: solve rate, regressions in the original tests, lines changed |

## How it works

A task is defined once, in a language-neutral way, by its **C ABI**: `task.json` lists
functions with scalar and slice parameters (`in:u8` with a length parameter is `const uint8_t *`,
`out:u32` is `uint32_t *`) and, for stateful APIs, opaque handles (`Counter *` in C, a raw
pointer to a `Box` in Rust, `(Box Counter)`/`(Ref Counter)`/`(Mut Counter)` in bedrock). From
that the harness generates `api.h` and a starter stub for each language. Every language builds `out/libsolution.a`, and the same C test programs link against
it, so all three are judged by identical tests.

Each phase of each trial:

1. **Workspace.** A fresh directory outside the repository with `TASK.md` (spec, API, build and
   grading rules), `api.h`, the stub, `public_test.c` (a few examples), `build.sh`, `test.sh`
   and, for bedrock, `docs/` (see [Fairness](#fairness)). The bedrock toolchain is a precompiled
   snapshot of this repository's compiler, also outside the repository.
2. **Agent.** `claude -p` runs in the workspace with only Bash, Read, Edit, Write, Glob and Grep,
   no MCP servers, no user settings or memory, and a budget and wall-clock limit. Its transcript
   is kept. `build.sh`/`test.sh` log every invocation (exit code, duration) to a file outside
   the workspace.
3. **Grading** copies the agent's `src/`, regenerates `api.h`, and:
   - records static metrics (lines of code, `unsafe` blocks in Rust, `#:requires` clauses,
     checked operations and audit-report entries in bedrock, ...);
   - times `build_reps` clean builds and one incremental rebuild;
   - links the **hidden tests** and runs each test in its own process. Inputs and output
     buffers end exactly at a `PROT_NONE` page, so a one-byte overrun faults in every language;
   - links the tests again with ASan+UBSan+LSan (the solution itself is instrumented for C and
     bedrock) to catch errors that do not fault, and leaks;
   - for tasks with threads, links them once more with ThreadSanitizer (C and bedrock solutions
     instrumented; Rust is not, because stable `rustc` has no sanitizer flags) to catch data
     races that happen not to corrupt a result.
4. **Follow-up.** A new session gets the solution plus a change request appended to `TASK.md`
   (a new function, or new behaviour) and is graded on the new hidden tests *and* the original
   ones, which catches regressions.
5. **Benchmarks** run after all agents finish, one at a time: the candidate and the task's C
   reference solution alternate for `bench_rounds` rounds; each benchmark calibrates its
   repetition count, takes the median of several samples, and checks that both produce the
   same checksum.

Results go to `results/<run-id>/` (git-ignored): per trial `trial.json`, and per phase the
transcript, the agent's `src/`, and `grade.json`; plus `summary.json` and `report.md` for the
run.

## Tasks

| Task | Difficulty | What it stresses | Follow-up |
|---|---|---|---|
| `checksums` | easy | Adler-32 (deferred modulo) and FNV-1a over byte buffers | streaming `adler32_update`, table-driven CRC-32 |
| `varint` | medium | LEB128 encode/decode, error precedence, capacity checks | ZigZag signed variants sharing the code |
| `utf8` | medium | strict UTF-8 validation with error offsets, throughput | UTF-8 to UTF-16 transcoding |
| `base64` | medium | strict RFC 4648 decoding, lookup tables, invalid-before-capacity rule | URL-safe unpadded variant |
| `tlv` | medium | binary container parsing: header, checksum, records, exact error order | format v2 with 32-bit lengths (overflow traps) |
| `distinct` | medium | hash set over u64 with heap allocation; patterned keys; leaks | `mode_u64` on the same table |
| `counter` | hard | a counter shared by many threads: lock-free hashing, atomics, exact capacity semantics under races, scaling from 1 to 4 threads; TSan | none |
| `lru` | hard | an LRU cache of byte strings behind a handle: per-entry allocation, replace/evict/remove freeing, leaks, use-after-free, double free | none |

`counter` and `lru` test the two places where bedrock's design should matter most to an agent:
sharing (state behind a `(Ref T)` can only change through atomics, which the checker enforces)
and ownership (values in a `Vec` or `HashMap` are freed when replaced or removed, and a `(Box T)`
handed back to `lru_free` frees everything it owns). There is no I/O task: bedrock exports have
no effects at the C boundary and the host owns I/O, so an I/O comparison through this C-ABI
harness would measure the C test driver, not the language.

Each task directory holds `task.json`, `spec.md`, `public_test.c`, `reference.c` (a simple,
obviously correct implementation the hidden tests compare against), `hidden_test.c`,
`bench.c`, `solutions/{c,rust,bedrock}/` (reference solutions, used by `validate` and as the
benchmark baseline), and `followup/` with the same files for the change request.

## Requirements

Linux x86-64 with: Racket 8.10+ and Z3 on `PATH` (for bedrock; the harness precompiles a
snapshot of the compiler with `raco make`), clang 18, rustc (stable, std only), Python 3.10+, and for the
sanitizer pass the clang runtime libraries (`libclang-rt-18-dev` on Ubuntu; without them that
pass is reported as unavailable rather than failing). The agent needs the `claude` CLI,
logged in.

Tested with clang 18.1, rustc 1.97, Racket 8.10, Z3 4.8.12, Python 3.13 and Claude Code 2.1.

## Running

```sh
cd eval
python3 run.py list                         # the tasks
python3 run.py validate                     # check every task and grader (no agent, no cost)
python3 run.py run --tasks checksums --langs bedrock,c --trials 1   # a small paid run
python3 run.py run                          # everything: 6 tasks x 3 languages x 3 trials x 2 phases
python3 run.py report results/<run-id>      # rewrite report.md / summary.json
python3 run.py regrade results/<run-id>     # re-grade stored solutions (after fixing a test)
```

`validate` runs two built-in agents through the whole pipeline: `reference` installs the
stored reference solution (it must pass every hidden test, be memory-clean, and produce valid
benchmarks) and `noop` leaves the stub (it must build and must fail). Run it after changing a
task or the harness.

Useful `run` options: `--model` (default `opus`, the Claude Code alias for the current Opus model), `--effort`, `--max-budget-usd`
(per phase, default 10), `--max-turns` (off by default; passed to the CLI, whose `--help` no longer lists it), `--timeout` (seconds per phase, default 3600),
`--trials`, `--jobs` (trials in parallel; benchmarks always run alone afterwards),
`--no-followup`, `--followup-base reference` (start every follow-up from the reference
solution, which separates "can extend code" from "wrote extensible code"), `--bedrock-docs
full|guide|none`, `--no-bench`, `--no-sanitizers`, `--work-root DIR` (default
`$TMPDIR/lmeval-work`; must be outside the repository).

**Cost.** Every `run` with the `claude-code` agent bills the account the `claude` CLI is
logged into: a full run is 108 agent sessions. Start with one task and one trial, and look at
`report.md` and a transcript before scaling up.

## Reading the report

`report.md` has one section per question above, a per-task table, and a head-to-head of bedrock
against each other language. Things to keep in mind:

- **Solve rate** comes with a 95% Wilson interval. With 3 trials per cell, differences of less
  than about 30 points are noise; use more trials or more tasks before drawing conclusions.
- **Speed** is computed over solved trials only, relative to the C reference solution
  (`1.00x` = as fast; higher is faster). A wrong solution has no speed. Benchmarks are
  sensitive to the machine: in a shared cloud container the same reference code measured
  anywhere from 0.80x to 1.01x across runs. Run the benchmark pass on a quiet machine, raise
  `--bench-rounds`, and treat differences under about 15% as noise unless they repeat.
- **Memory faults** and **sanitizer errors** count failures that a C test would see as a
  crash or silent corruption. Bedrock's proof gate and Rust's bounds checks turn many of
  these into build errors or panics instead; the report shows which happened.
- **Build time** includes bedrock's proof checking. The agent-side numbers (builds, failed
  builds, time waiting) show how much the compiler slowed or guided the agent, which matters
  as much as wall-clock compile speed. The starting stub always builds, so failed builds are
  counted over the whole session, not before a first success.
- **Time to the first passing `./test.sh`** measures how fast the agent reached code that
  passes the public tests. Wall time is less useful for this: agents keep optimizing after
  that point, and how long they keep at it varies more than the language does.
- **Contamination** flags a transcript that touched the repository, the hidden tests or the
  task directory. Treat flagged trials as invalid.

## Fairness

- **Training data.** C and Rust are in the model's training data; bedrock is not. The agent
  gets `docs/bedrock-guide.md` (`lang-guides/bedrock.md`, a concise primer with the proof
  rules and known compiler bugs), and with `--bedrock-docs full` (the default) also the design
  document, the standard library sources and a worked example. `--bedrock-docs guide|none` is
  the ablation: how much of the result is the language and how much the documentation.
- **Same contract.** All languages get the same spec, tests, limits and prompt, except a
  paragraph on how to build. Rust is plain `rustc` with `std` only (no Cargo, no crates); C
  is clang `-O3`; bedrock is built with its default `-O3`.
- **Isolation.** The workspace lives outside the repository and the agent is told to stay in
  it, but it runs with full shell access (`--permission-mode bypassPermissions`) and is not
  sandboxed: it could read the hidden tests if it went looking. The contamination check
  catches the obvious cases. For results you intend to publish, run the harness in a
  disposable container or VM that holds only the toolchains and the eval.
- **The baseline.** Speedups are against our C reference, which is careful but not
  heroic (scalar code, no SIMD intrinsics). Our reference solutions in Rust and bedrock measured
  0.8x to 1.05x of it. A candidate faster than 1.00x beat our C.

## Extending

**A task.** Copy an existing task directory. Write `task.json` (scalar types: `u8`...`u64`,
`i8`...`i64`, `bool`; pointer parameters `in:T`/`out:T` with a `len` naming a `u64`
parameter; opaque handles declared in `"handles"` and used as `ref:H` (shared, possibly by
several threads), `mut:H` (exclusive), `own:H` (freed by the call) and the return type `new:H`;
`void` returns; `"sanitizers": ["address", "thread"]` adds the ThreadSanitizer pass), `spec.md` (what the agent reads), `public_test.c`, `reference.c` (functions named
`ref_*`, included by the hidden tests and the benchmark), `hidden_test.c` and `bench.c` using
`harness/evalh.h` (`TEST`, `CHECK*`, `BENCH`, `eh_bench_run`, `eh_guarded*`), reference
solutions in `solutions/`, and optionally `followup/` with `"followup_api"` in `task.json`
(an empty list for a behaviour-only change). Initial hidden tests also run against follow-up
code, so they must not depend on behaviour the follow-up changes. Then run
`python3 run.py validate --tasks <id>`, and try a few deliberately broken solutions to check
the tests catch them.

**A language.** Subclass `Language` in `lmeval/langs.py`: stub rendering (`lmeval/tasks.py`),
build commands, optional sanitizer build, static metrics, and prompt notes. Register it in
`LANGUAGES`.

**An agent.** Subclass the agent interface in `lmeval/agents.py` (`run(spec) -> AgentResult`)
and add it to `AGENTS` and the `--agent` choices in `run.py`.

## Compiler issues found while building this

Writing the bedrock reference solutions turned up four compiler bugs, documented with
workarounds in `lang-guides/bedrock.md`: abort effects with payloads fail to lower; `handle`
inside a generic function is misreported as unhandled; calling an `export-c` function from
bedrock fails to resolve; and `--sanitize address` (or `thread`) with `-g` emits invalid LLVM IR.
