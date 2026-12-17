# lang-maker LLM eval: `agents-r2`

Agent `external`, effort `default`, 1 trial(s) per task and language, budget $10.0 and 14400.0 s per phase. Bedrock docs: `full`.

- bedrock: lang-maker@61be3fc; Welcome to Racket v8.10 [cs].; Z3 version 4.8.12 - 64 bit
- c: Ubuntu clang version 18.1.3 (1ubuntu1)
- rust: rustc 1.97.0 (2d8144b78 2026-07-07)

## Can it do it? Is it correct?

| metric | bedrock | c | rust |
|---|---|---|---|
| solved (all hidden tests pass) [95% CI] | 2/2 (100%) [34%–100%] | 2/2 (100%) [34%–100%] | 2/2 (100%) [34%–100%] |
| final code builds | 100% | 100% | 100% |
| mean hidden-test pass rate | 100% | 100% | 100% |
| trials with out-of-bounds faults | 0 | 0 | 0 |
| trials with sanitizer errors | 0 | 0 | 0 |
| trials with leaks | 0 | 0 | 0 |
| trials with data races (ThreadSanitizer; checked trials) | 0 (1) | 0 (1) | 0 (0) |
| trials with hangs | 0 | 0 | 0 |

## Is it fast?

| metric | bedrock | c | rust |
|---|---|---|---|
| speed vs optimized C reference (geomean, >1 = faster) | 1.55x | 2.54x | 2.42x |
| range over solved trials | 0.75–3.23 | 1.13–5.70 | 1.16–5.08 |
| solved trials benchmarked | 2 | 2 | 2 |

## Is it fast to compile?

| metric | bedrock | c | rust |
|---|---|---|---|
| cold build of final solution (median s) | 3.64 | 0.15 | 0.21 |
| rebuild after a one-line edit (median s) | 1.71 | 0.14 | 0.21 |
| agent's total wait on ./build.sh (median s) | 77.1 | 12.9 | 17.3 |

## What did it cost the agent?

| metric | bedrock | c | rust |
|---|---|---|---|
| turns (median) | 114 | 88 | 76 |
| cost USD (median / total) | – / 0.00 | – / 0.00 | – / 0.00 |
| wall time s (median) | 3445 | 2839 | 3853 |
| time to first passing ./test.sh, s (median) | 606 | 368 | 460 |
| output tokens (median) | 235926 | 171674 | 185824 |
| ./build.sh calls (median) | 24 | 26 | 27 |
| failed ./build.sh calls (median / total) | 4 / 7 | 0 / 0 | 0 / 0 |
| failed ./test.sh runs (total) | 0 | 0 | 1 |
| lines of code (median) | 582 | 410 | 638 |
| unsafe blocks (median) | 6 | n/a | 14 |
| agent errors / contaminated trials | 0 / 0 | 0 / 0 | 0 / 0 |

## Per task

| task | lang | solved | pass rate | speed vs C ref | cold build s | turns | agent s | cost $ | follow-up solved | follow-up agent s |
|---|---|---|---|---|---|---|---|---|---|---|
| counter | bedrock | 1/1 (100%) [21%–100%] | 100% | 3.23x | 2.85 | 84 | 3443 | – | – | – |
| counter | c | 1/1 (100%) [21%–100%] | 100% | 5.70x | 0.19 | 100 | 3509 | – | – | – |
| counter | rust | 1/1 (100%) [21%–100%] | 100% | 5.08x | 0.27 | 93 | 4461 | – | – | – |
| lru | bedrock | 1/1 (100%) [21%–100%] | 100% | 0.75x | 4.43 | 144 | 3447 | – | – | – |
| lru | c | 1/1 (100%) [21%–100%] | 100% | 1.13x | 0.10 | 77 | 2169 | – | – | – |
| lru | rust | 1/1 (100%) [21%–100%] | 100% | 1.16x | 0.14 | 60 | 3245 | – | – | – |

## Bedrock vs c, task by task

| task | solve rate bedrock / c | median cost $ bedrock / c | median agent s bedrock / c | speed vs C ref bedrock / c |
|---|---|---|---|---|
| counter | 100% / 100% | – / – | 3443 / 3509 | 3.23x / 5.70x |
| lru | 100% / 100% | – / – | 3447 / 2169 | 0.75x / 1.13x |

Tasks where bedrock is better / tied / worse: solve rate 0/2/0; agent time 0/1/1 (within 10% counts as tied); speed 0/0/2 (within 5% counts as tied).

## Bedrock vs rust, task by task

| task | solve rate bedrock / rust | median cost $ bedrock / rust | median agent s bedrock / rust | speed vs C ref bedrock / rust |
|---|---|---|---|---|
| counter | 100% / 100% | – / – | 3443 / 4461 | 3.23x / 5.08x |
| lru | 100% / 100% | – / – | 3447 / 3245 | 0.75x / 1.16x |

Tasks where bedrock is better / tied / worse: solve rate 0/2/0; agent time 1/1/0 (within 10% counts as tied); speed 0/0/2 (within 5% counts as tied).

Notes: speed is measured only for solved trials, against the task's optimized C reference built with `clang -O3` and run interleaved on the same machine. Sanitizer runs instrument the solution for C and bedrock; Rust solutions are run uninstrumented under an instrumented harness. Bedrock agents also receive language documentation (other languages are known to the model); that asymmetry is part of what is measured.
