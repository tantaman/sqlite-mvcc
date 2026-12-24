# Explore Tooling A/B Evaluation (`eval/explore_eval.py`)

Paired A/B benchmark measuring whether Bedrock's source-exploration CLI (`def`, `refs`, `callers`, `callees`, `tree`, `outline`, `search`, `similar`, `graph`) improves agent localization cost, total tokens/cost, turns, and solve rate on real multi-file maintenance tasks in this repository.

## How it works

Each task in `eval/explore_tasks/<id>/` is derived from a real historical bug fix or feature commit:

- `task.json` — metadata, `code_files` (restored by `reference`), `test_files` (locked during grading), and `grade_cmd`.
- `prompt.md` — realistic issue/feature description (no `.rkt` file paths or internal function names leaked).
- `revert.patch` — applied to a clean `git archive HEAD` snapshot to revert the task's code and regression tests.
- `hidden_test.patch` — applied only during grading after resetting `tests/` so agents cannot see or tamper with hidden checks.

Every trial workspace is exported via `git archive HEAD`, patched with `revert.patch`, and initialized as a fresh 1-commit git repository (zero commit history leak, while `git diff`, `git status`, `git ls-files`, and `git grep` work normally).

### Arms

- **`baseline`**: Strips the explore-command section from `CLAUDE.md` and `README.md` and disables explore subcommands in `bin/lang-maker`. The agent uses standard `Read`, `Grep`, `Glob`, and `Bash` (plus `bin/lang-maker check`/`build`/`test` and `make`).
- **`explore`**: Identical workspace with `CLAUDE.md` and `bin/lang-maker` explore commands enabled.

Both arms share a precompiled `bedrockc` binary (`BEDROCKC`) and warm content-addressed `BEDROCK_BUILD_CACHE_DIR` and `BEDROCK_PROOF_CACHE_DIR` outside the workspace.

## Usage

```sh
# List tasks
python3 eval/explore_eval.py list

# Validate every task (zero LLM spend: noop must FAIL, reference must PASS)
python3 eval/explore_eval.py validate

# Run paired A/B evaluation with Claude Code
python3 eval/explore_eval.py run --agent claude-code --arms baseline,explore --trials 3

# Run a single pilot task
python3 eval/explore_eval.py run --agent claude-code --tasks window-range-null,agg-filter-where --trials 2

# Re-generate report from saved transcripts
python3 eval/explore_eval.py report eval/results/<run-id>
```

## Metrics captured

- **Pass rate** on hidden tests (after resetting any agent edits under `tests/`).
- **Localization cost**: input+cache tokens, turns, and tool calls **before the first `Edit`/`Write`**.
- **Total cost ($)**, **total turns**, **peak context size** (largest single-turn prompt), and **wall time**.
- **Tool telemetry**: `Read` / `Grep` / unique files read, plus per-subcommand usage of `def`, `refs`, `callers`, `callees`, `tree`, `outline`, `search`, `similar`, and `graph`.
