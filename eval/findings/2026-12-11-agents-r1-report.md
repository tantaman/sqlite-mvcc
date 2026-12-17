# lang-maker LLM eval: `agents-r1`

Agent `external`, effort `default`, 1 trial(s) per task and language, budget $10.0 and 14400.0 s per phase. Bedrock docs: `full`.

- bedrock: lang-maker@61be3fc; Welcome to Racket v8.10 [cs].; Z3 version 4.8.12 - 64 bit
- c: Ubuntu clang version 18.1.3 (1ubuntu1)
- rust: rustc 1.97.0 (2d8144b78 2026-07-07)

## Can it do it? Is it correct?

| metric | bedrock | c | rust |
|---|---|---|---|
| solved (all hidden tests pass) [95% CI] | 6/6 (100%) [61%–100%] | 6/6 (100%) [61%–100%] | 6/6 (100%) [61%–100%] |
| final code builds | 100% | 100% | 100% |
| mean hidden-test pass rate | 100% | 100% | 100% |
| trials with out-of-bounds faults | 0 | 0 | 0 |
| trials with sanitizer errors | 0 | 0 | 0 |
| trials with leaks | 0 | 0 | 0 |
| trials with data races (ThreadSanitizer; checked trials) | 0 (0) | 0 (0) | 0 (0) |
| trials with hangs | 0 | 0 | 0 |

## Is it fast?

| metric | bedrock | c | rust |
|---|---|---|---|
| speed vs optimized C reference (geomean, >1 = faster) | 2.35x | 5.60x | 5.33x |
| range over solved trials | 1.39–4.70 | 2.91–10.81 | 2.71–10.91 |
| solved trials benchmarked | 6 | 6 | 6 |

## Is it fast to compile?

| metric | bedrock | c | rust |
|---|---|---|---|
| cold build of final solution (median s) | 5.89 | 0.29 | 0.38 |
| rebuild after a one-line edit (median s) | 1.00 | 0.30 | 0.42 |
| agent's total wait on ./build.sh (median s) | 94.8 | 8.4 | 36.4 |

## What did it cost the agent?

| metric | bedrock | c | rust |
|---|---|---|---|
| turns (median) | 96 | 64 | 78 |
| cost USD (median / total) | – / 0.00 | – / 0.00 | – / 0.00 |
| wall time s (median) | 3396 | 2234 | 2994 |
| time to first passing ./test.sh, s (median) | 211 | 251 | 320 |
| output tokens (median) | 211405 | 155181 | 233972 |
| ./build.sh calls (median) | 26 | 12 | 30 |
| failed ./build.sh calls (median / total) | 2 / 15 | 0 / 2 | 0 / 4 |
| failed ./test.sh runs (total) | 1 | 0 | 0 |
| lines of code (median) | 224 | 502 | 583 |
| unsafe blocks (median) | 0 | n/a | 4 |
| agent errors / contaminated trials | 0 / 0 | 0 / 0 | 0 / 0 |

## Is it maintainable? (follow-up change request)

| metric | bedrock | c | rust |
|---|---|---|---|
| solved: new + old hidden tests [95% CI] | 6/6 (100%) [61%–100%] | 6/6 (100%) [61%–100%] | 6/6 (100%) [61%–100%] |
| trials that broke existing behaviour | 0 | 0 | 0 |
| lines changed (median) | 338 | 267 | 370 |
| turns (median) | 47 | 40 | 38 |
| cost USD (median) | – | – | – |
| wall time s (median) | 1194 | 1292 | 947 |
| time to first passing ./test.sh, s (median) | 574 | 328 | 332 |
| output tokens (median) | 81696 | 81658 | 59672 |
| failed ./build.sh calls (median / total) | 0 / 9 | 0 / 0 | 0 / 0 |
| failed ./test.sh runs (total) | 2 | 3 | 1 |
| started from the reference solution | 0 | 0 | 0 |

## Per task

| task | lang | solved | pass rate | speed vs C ref | cold build s | turns | agent s | cost $ | follow-up solved | follow-up agent s |
|---|---|---|---|---|---|---|---|---|---|---|
| base64 | bedrock | 1/1 (100%) [21%–100%] | 100% | 2.54x | 10.71 | 77 | 1689 | – | 1/1 (100%) [21%–100%] | 1050 |
| base64 | c | 1/1 (100%) [21%–100%] | 100% | 5.60x | 0.26 | 27 | 749 | – | 1/1 (100%) [21%–100%] | 704 |
| base64 | rust | 1/1 (100%) [21%–100%] | 100% | 5.50x | 0.23 | 15 | 593 | – | 1/1 (100%) [21%–100%] | 758 |
| checksums | bedrock | 1/1 (100%) [21%–100%] | 100% | 1.39x | 7.66 | 81 | 3894 | – | 1/1 (100%) [21%–100%] | 978 |
| checksums | c | 1/1 (100%) [21%–100%] | 100% | 3.21x | 0.48 | 66 | 2733 | – | 1/1 (100%) [21%–100%] | 715 |
| checksums | rust | 1/1 (100%) [21%–100%] | 100% | 2.71x | 0.66 | 66 | 3061 | – | 1/1 (100%) [21%–100%] | 370 |
| distinct | bedrock | 1/1 (100%) [21%–100%] | 100% | 2.06x | 4.12 | 95 | 3657 | – | 1/1 (100%) [21%–100%] | 2384 |
| distinct | c | 1/1 (100%) [21%–100%] | 100% | 6.54x | 0.66 | 97 | 4994 | – | 1/1 (100%) [21%–100%] | 4033 |
| distinct | rust | 1/1 (100%) [21%–100%] | 100% | 4.48x | 0.64 | 156 | 4888 | – | 1/1 (100%) [21%–100%] | 2754 |
| tlv | bedrock | 1/1 (100%) [21%–100%] | 100% | 1.87x | 2.66 | 130 | 3217 | – | 1/1 (100%) [21%–100%] | 1436 |
| tlv | c | 1/1 (100%) [21%–100%] | 100% | 2.91x | 0.23 | 66 | 2351 | – | 1/1 (100%) [21%–100%] | 1898 |
| tlv | rust | 1/1 (100%) [21%–100%] | 100% | 2.99x | 0.45 | 98 | 2409 | – | 1/1 (100%) [21%–100%] | 1135 |
| utf8 | bedrock | 1/1 (100%) [21%–100%] | 100% | 4.70x | 3.00 | 97 | 2788 | – | 1/1 (100%) [21%–100%] | 1337 |
| utf8 | c | 1/1 (100%) [21%–100%] | 100% | 8.32x | 0.26 | 47 | 1329 | – | 1/1 (100%) [21%–100%] | 1743 |
| utf8 | rust | 1/1 (100%) [21%–100%] | 100% | 10.55x | 0.22 | 78 | 2927 | – | 1/1 (100%) [21%–100%] | 1935 |
| varint | bedrock | 1/1 (100%) [21%–100%] | 100% | 2.67x | 7.89 | 102 | 3576 | – | 1/1 (100%) [21%–100%] | 273 |
| varint | c | 1/1 (100%) [21%–100%] | 100% | 10.81x | 0.32 | 61 | 2117 | – | 1/1 (100%) [21%–100%] | 842 |
| varint | rust | 1/1 (100%) [21%–100%] | 100% | 10.91x | 0.31 | 77 | 3561 | – | 1/1 (100%) [21%–100%] | 733 |

## Bedrock vs c, task by task

| task | solve rate bedrock / c | median cost $ bedrock / c | median agent s bedrock / c | speed vs C ref bedrock / c |
|---|---|---|---|---|
| base64 | 100% / 100% | – / – | 1689 / 749 | 2.54x / 5.60x |
| checksums | 100% / 100% | – / – | 3894 / 2733 | 1.39x / 3.21x |
| distinct | 100% / 100% | – / – | 3657 / 4994 | 2.06x / 6.54x |
| tlv | 100% / 100% | – / – | 3217 / 2351 | 1.87x / 2.91x |
| utf8 | 100% / 100% | – / – | 2788 / 1329 | 4.70x / 8.32x |
| varint | 100% / 100% | – / – | 3576 / 2117 | 2.67x / 10.81x |

Tasks where bedrock is better / tied / worse: solve rate 0/6/0; agent time 1/0/5 (within 10% counts as tied); speed 0/0/6 (within 5% counts as tied).

## Bedrock vs rust, task by task

| task | solve rate bedrock / rust | median cost $ bedrock / rust | median agent s bedrock / rust | speed vs C ref bedrock / rust |
|---|---|---|---|---|
| base64 | 100% / 100% | – / – | 1689 / 593 | 2.54x / 5.50x |
| checksums | 100% / 100% | – / – | 3894 / 3061 | 1.39x / 2.71x |
| distinct | 100% / 100% | – / – | 3657 / 4888 | 2.06x / 4.48x |
| tlv | 100% / 100% | – / – | 3217 / 2409 | 1.87x / 2.99x |
| utf8 | 100% / 100% | – / – | 2788 / 2927 | 4.70x / 10.55x |
| varint | 100% / 100% | – / – | 3576 / 3561 | 2.67x / 10.91x |

Tasks where bedrock is better / tied / worse: solve rate 0/6/0; agent time 1/2/3 (within 10% counts as tied); speed 0/0/6 (within 5% counts as tied).

Notes: speed is measured only for solved trials, against the task's optimized C reference built with `clang -O3` and run interleaved on the same machine. Sanitizer runs instrument the solution for C and bedrock; Rust solutions are run uninstrumented under an instrumented harness. Bedrock agents also receive language documentation (other languages are known to the model); that asymmetry is part of what is measured.
