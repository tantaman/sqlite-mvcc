# Experiments

Inputs and recorded outputs for the nine tests listed in the design doc's appendix
("Appendix: tests and the original gist").

Nothing here implements the design. Tests 1 to 6 check claims made in the
[original gist](../docs/original-gist/). Tests 7 to 9 run LLVM on hand-written input in
the shape the design would emit.

## Running

```bash
experiments/run.sh
```

A run takes about two minutes, nearly all of it test 6 waiting for a solver timeout.
To shorten that wait:

```bash
SYM_TIMEOUT=10 experiments/run.sh
```

The script needs `mlir-opt`, `mlir-translate`, `opt`, `clang`, `z3` and `nm` on x86-64
Linux. On Ubuntu 24.04 they come from the packages `clang-18`, `llvm-18`,
`mlir-18-tools`, `z3` and `binutils`. Other tool paths can be given through the
variables `MLIR_OPT`, `MLIR_TRANSLATE`, `OPT`, `CLANG` and `Z3`.

Each line of output is one of:

| Line | Meaning |
|---|---|
| `pass` / `FAIL` | A claim the design relies on. Any `FAIL` makes the script exit 1. |
| `same` / `DIFF` | A measurement compared with the recorded run. A `DIFF` is reported but does not fail the script, because it can come from a different LLVM or Z3 version. |

## Tests

The recorded run was on 10 December 2026: Ubuntu 24.04, LLVM, MLIR and clang 18.1.3,
Z3 4.8.12.

| # | Question | Inputs | Recorded result |
|---|---|---|---|
| 1 | Does the gist's MLIR lower with the flags it lists? | `packet/packet.mlir` | Yes. clang warns that the module carries no target triple. |
| 2 | Do the two byte loads fuse into one 16-bit load? | The assembly from test 1 | Yes: `movzx eax, word ptr [rdi + rdx]`, in a function of 12 instructions. |
| 3 | Does the object link to C with no runtime? | `packet/harness.c` | Yes. One symbol, and all six results correct. |
| 4 | Are the bounds obligations proven under `n >= 8` and `off <= n - 2`? | `proofs/vc_good.smt2` | `unsat`, so proven. |
| 5 | Is the lazy precondition `off + 2 <= n` refuted by `off = 2^64 - 1`, `n = 8`? | `proofs/vc_lazy.smt2`, `proofs/vc_lazy_claimed.smt2` | Yes: `sat` for both. Left free, Z3 returns a different counterexample. |
| 6 | How do proofs scale with a symbolic element size? | `proofs/row_const.smt2`, `proofs/row_sym.smt2` | Constant size 16: `unsat` in 0.05 s. Symbolic size: timeout at 120 s. |
| 7 | Is MLIR needed for the result in test 2? | `packet/direct_inbounds.ll`, `packet/direct_plain.ll` | No. Hand-written LLVM IR gives the same instructions, with and without `inbounds`. |
| 8 | Does a tagged abort result optimize away? | `packet/tagged_scalar.ll`, `packet/tagged.ll` | Scalars joined at one exit: the same 12 instructions. A struct constant on the abort path: 22 instructions and a dead test of the tag. |
| 9 | Do three languages fuse into one loop? | `query/query.c`, `query/pool_test.c` | One function with two calls, the pin and the unpin, and none in the scan loop. All five cases correct. |

## Files

- `packet/packet.mlir` is the MLIR module from the gist, unchanged. `run.sh` checks it
  against the copy of the gist in `docs/original-gist/`.
- `packet/packet.rkt` is the source of worked example 1, as the design doc lists it.
  Nothing compiles it: `#lang bedrock` is not implemented yet. The `.ll` files beside it
  are the LLVM IR the design would emit for it, written by hand.
- `packet/harness.c` calls `process_packet` with six inputs. Tests 3 and 8 use it.
- `query/schema.rkt`, `packet.rkt`, `storage.rkt`, `query.rkt` and `server.rkt` are the
  five modules of worked example 2, as the design doc lists them. Like `packet/packet.rkt`,
  nothing compiles them.
- `query/query.c` is a hand transliteration into C of the Core IR the design would
  produce for worked example 2 after specialization: one static function per Core
  function, aborts as integer tags, closures lifted. It is not compiler output.
- `query/pool_test.c` is a toy buffer pool and five cases for `handle_query`.
- `packet/expected/` and `query/expected/` hold the assembly and program output from
  the recorded run.
- `build/` is created by `run.sh` and ignored by git.

## Limits

- The gist's Rosette module and Turnstile rule were not run, so they have no test here.
- Test 6 was timed on Z3 4.8.12, an old release. A current one may do better.
- `row_const.smt2` and `row_sym.smt2` state "no overflow" as a 128-bit multiply with a
  zero high half, because Z3 4.8.12 rejects `bvumul_noovfl`.
- The assembly checks assume x86-64 and were only run with LLVM 18.1.3.
