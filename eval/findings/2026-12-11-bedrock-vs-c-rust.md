# Bedrock vs C vs Rust with real coding agents (2026-12-11)

Question: does `#lang bedrock` help a coding agent reach correct, fast, maintainable code
compared with the same task in C or Rust? And do bedrock's memory management and threading
give it an edge on allocation-heavy and concurrent work?

Setup:
- One Claude Code subagent per task, language and phase: 36 agent sessions in all.
- Each agent worked alone in its own workspace, with the task text, a C header, public tests
  and a build script.
- The bedrock agents also got the language guide and docs.
- Grading used hidden tests (one process per test, guarded buffers), ASan+UBSan+LSan, TSan
  for the threaded task, and benchmarks interleaved against an optimized C reference.
- After the agents finished, every solution was regraded serially on the idle 4-core
  machine.
- Full reports: [r1](2026-12-11-agents-r1-report.md) (base64, checksums, distinct, tlv,
  utf8, varint, each with a follow-up change request) and
  [r2](2026-12-11-agents-r2-report.md) (counter, lru).

## Short answer

- **Correctness: no difference.**
  - Every agent in every language passed every hidden test, first attempt and follow-up.
  - No language had a sanitizer error, leak, out-of-bounds fault or data race.
  - These tasks did not separate the languages on correctness: C and Rust agents also wrote
    memory-safe, race-free code, and they found their own bugs with fuzzers they wrote.
- **Getting to working code: about the same.**
  - Median time to the first passing `./test.sh` on a fresh task was 271 s (bedrock), 251 s
    (C) and 320 s (Rust).
  - On follow-up changes bedrock was slower: 574 s vs 328 s and 332 s.
  - Bedrock agents hit more compiler rejections: 22 failed builds on fresh tasks against 2
    for C and 4 for Rust, plus 9 on follow-ups against 0 and 0. Most were proof obligations
    Z3 refuted, usually fixed by let-binding a value or adding a `#:requires`.
- **Total agent time: bedrock longer.**
  - The median session was 3396 s (bedrock), 2234 s (C) and 2994 s (Rust) on r1.
  - Most of the gap comes after the first passing test, when agents optimize. Bedrock builds
    are slower (5.9 s cold vs 0.3 s and 0.4 s), and agents waited a median 95 s per session
    on `./build.sh` vs 8 s and 36 s.
- **Performance: bedrock solutions beat the C reference, but C and Rust agents beat bedrock.**
  - Geometric-mean speedup over the optimized C reference: 2.35x for bedrock vs 5.60x (C)
    and 5.33x (Rust) on r1, and 1.55x vs 2.54x and 2.42x on r2.
  - Nearly all of the gap is SIMD. The C and Rust agents used AVX2, AVX-512, VBMI2 and
    VPCLMULQDQ intrinsics behind runtime CPU dispatch. Bedrock only targets baseline x86-64
    (SSE2) and has no intrinsics.
  - Where SIMD does not help, bedrock matches or beats C: FNV on short inputs, ASCII UTF-8
    validation, small TLV records, hot-key counting.
- **Memory management (lru): correct and leak-free, but slower.**
  - Bedrock ran at 0.71–0.81x the reference; C and Rust ran at 0.94–1.38x.
  - The bedrock agent blamed its value copies, which compile to 16-byte SSE moves while
    glibc `memcpy` uses AVX.
- **Threading (counter): correct and race-free under TSan, but not faster.**
  - On spread-out keys over 4 threads, bedrock reached 1.13–1.70x the reference, against
    2.5–11.6x for C and 2.65–8.0x for Rust.
  - The agent dropped to `bedrock/unsafe` (11 unsafe blocks) to allocate table segments
    lazily and shared between threads. Safe bedrock has no atomic pointer and no once-cell.
  - It blamed the large-table gap on bedrock having no prefetch instruction.
- **Effects and I/O: not measured.** Every task crosses a C ABI, and effects do not cross
  it, so there is no I/O task. One agent hit an effect-system bug (below).

So on these tasks bedrock did not let agents reach correct solutions more reliably than C or
Rust, because the agents already reached them every time in all three. Where bedrock costs
agents, it costs time: slower builds and proof iterations. Where it costs the result, it
costs speed: no wide SIMD, no prefetch and no static data. Telling the languages apart on
correctness would need harder tasks, where C and Rust agents fail some of the time, and
more trials per cell.

## Benchmarks (speed vs optimized C reference, >1 = faster)

| task | bench | bedrock | c | rust |
|---|---|---|---|---|
| base64 | base64_decode_4MiB | 2.85x | 8.06x | 8.04x |
| base64 | base64_encode_3MiB | 2.26x | 3.90x | 3.76x |
| checksums | adler32_4096x37B | 0.95x | 1.54x | 1.00x |
| checksums | adler32_4MiB | 3.89x | 7.20x | 7.21x |
| checksums | fnv1a64_4096x37B | 1.00x | 0.97x | 0.97x |
| checksums | fnv1a64_4MiB | 1.00x | 9.87x | 7.71x |
| distinct | count_distinct_4M_1000_distinct | 2.44x | 6.62x | 4.71x |
| distinct | count_distinct_4M_1M_distinct | 1.60x | 4.31x | 2.93x |
| distinct | count_distinct_4M_all_distinct | 3.31x | 15.12x | 8.23x |
| distinct | count_distinct_4M_strided_2_32 | 1.38x | 4.24x | 3.53x |
| tlv | tlv_parse_1MiB_checksummed | 2.90x | 6.47x | 6.52x |
| tlv | tlv_parse_64k_small_records | 1.21x | 1.31x | 1.37x |
| utf8 | utf8_validate_ascii_4MiB | 1.07x | 0.88x | 1.34x |
| utf8 | utf8_validate_mixed_4MiB | 20.56x | 78.94x | 83.22x |
| varint | varint_decode_1M | 2.03x | 12.02x | 12.63x |
| varint | varint_encode_1M | 3.51x | 9.72x | 9.41x |
| counter | add_4M_16_hot_keys_4_threads | 72.83x | 26.31x | 32.14x |
| counter | add_4M_1M_keys_4_threads | 1.70x | 11.60x | 8.04x |
| counter | add_4M_50k_keys_1_thread | 0.78x | 1.39x | 0.97x |
| counter | add_4M_50k_keys_4_threads | 1.13x | 2.50x | 2.65x |
| lru | gets_and_puts_20k_keys_4MB | 0.81x | 0.94x | 1.01x |
| lru | gets_and_puts_400k_keys_64MB | 0.71x | 1.11x | 1.17x |
| lru | put_churn_1MB | 0.72x | 1.38x | 1.31x |

The 16-hot-keys counter results are inflated in every language: all three agents merged
repeated keys within a call, which the spec allows, while the reference does one atomic
increment per key. The 9.9x C result on 4 MiB FNV-1a is real: that agent bit-sliced the
serial FNV recurrence across AVX-512 lanes. The bedrock agent reported it "found no way"
to speed FNV up.

## Time to the first passing `./test.sh` (seconds from agent start)

| task | phase | bedrock | c | rust |
|---|---|---|---|---|
| base64 | initial | 347 | 318 | 304 |
| checksums | initial | 137 | 975 | 724 |
| counter | initial | 519 | 588 | 652 |
| distinct | initial | 171 | 211 | 285 |
| lru | initial | 694 | 148 | 269 |
| tlv | initial | 74 | 76 | 89 |
| utf8 | initial | 251 | 254 | 336 |
| varint | initial | 291 | 248 | 348 |
| base64 | followup | 853 | 287 | 445 |
| checksums | followup | 726 | 415 | 220 |
| distinct | followup | 902 | 900 | 689 |
| tlv | followup | 421 | 168 | 179 |
| utf8 | followup | 153 | 368 | 451 |
| varint | followup | 79 | 259 | 162 |

The public tests are a subset of the hidden tests, so a pass here does not mean the hidden
tests would also have passed at that moment. Every final solution passed them.

## Language gaps the bedrock agents reported

The follow-up plan for closing these gaps, and the iteration-speed ones, is in
[docs/follow-ups.md](../../docs/follow-ups.md).

These are the agents' own reports, checked against their code where noted. They are
candidates for language work, ranked by how much they cost the results:

1. **No SIMD beyond SSE2, no target features, no intrinsics.** This is the main
   performance gap on every throughput task. It covers AVX2, AVX-512 and VBMI2 shuffles,
   carry-less multiply for CRC, and the bit-sliced FNV.
2. **No prefetch.** The counter agent could not close a 1.2–1.7x gap on large tables. It
   tried batched and ring look-ahead loads as workarounds.
3. **No static constant data.** The crc32 follow-up builds its 9 KB of tables with a
   compile-time macro, but each call copies them onto the stack, so inputs under about 256
   bytes are slower than C.
4. **Byte copies compile to 16-byte moves** where glibc `memcpy` uses AVX. This slowed lru
   cache hits by about 1.4x.
5. **Concurrent lazy allocation needs `unsafe`.** Safe bedrock has no atomic pointer and no
   once-initialized slot, so the counter's segment table uses raw pointers (checked: 11
   `unsafe` blocks in `counter/bedrock`).
6. **Compiler limits and bugs hit while reusing code** (distinct follow-up):
   - Each function allows at most 64 specialized copies.
   - A `handle` inside any function that takes closure parameters is reported as an
     unhandled effect, not only inside `#:forall` functions as the guide says.
   - Two nested `let-view #:mut` borrows of different fields of one struct are rejected.
   - A function with a single caller is always inlined, which spilled registers in a hot
     loop. Adding a second call site recovered 40%.
7. **Unrolling by hand.** The tlv agent wrote a Python generator (`bench/gen.py`, outside
   the build) that expands balanced byte-sum trees into `src/solution.rkt`, to get LLVM to
   vectorize. Its follow-up diff is mostly regenerated code.

What worked well for bedrock agents on follow-ups:
- Closure-specialized generic functions let them share one loop between old and new entry
  points with no copy-paste. The varint follow-up (`zigzag_*` over the existing encoder)
  took 273 s, against 842 s for C and 733 s for Rust.
- Several agents noted that the compiler proved every buffer access.

## Caveats

- **One trial per cell.** A 6/6 solve rate has a 95% interval of 61–100%. Nothing here is
  statistically separated except build time and the SIMD-driven speed gap.
- **Load during the sessions.** About 20 agents ran at once on 4 cores, so session times
  and the agents' own timings are noisy. The benchmark numbers above come from the serial
  regrade on the idle machine; anything under about 15% is still noise.
- **Isolation was by instruction.** No transcript touched the hidden tests, the references
  or other agents' work. Some agents wrote temp files to `/tmp` and the shared scratchpad,
  and one ran `ls` on the scratchpad, which showed the names of other runs' files.
- **Docs asymmetry.** Bedrock agents read the language guide; C and Rust are known to the
  model. That is part of what is measured.
- **Rust under TSan.** Rust solutions are not TSan-instrumented, because stable rustc has
  no `-Z sanitizer`. Only the bedrock and C counter solutions were race-checked.
- **Sessions are reported in seconds, not dollars.** The external-agent mode records no
  cost.
