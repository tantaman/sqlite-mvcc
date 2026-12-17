# Follow-ups: closing the gap with C and Rust for agent-written code

This list comes from the first real-agent run of the eval (36 Claude Code sessions, 8
tasks, bedrock vs C vs Rust). The write-up is in
[eval/findings/2026-12-11-bedrock-vs-c-rust.md](../eval/findings/2026-12-11-bedrock-vs-c-rust.md).

The main results:
- **Correctness:** every language solved every task, with clean sanitizers.
- **Code speed:** bedrock code ran at 2.35x the optimized C reference; the C and Rust
  agents' code ran at 5.6x and 5.3x.
- **Failed builds:** bedrock agents had 22 on fresh tasks, against 2 for C and 4 for Rust.
- **Waiting on builds:** a median 95 s per session, against 8 s and 36 s.
- **Time to first passing test:** about the same on fresh tasks, but slower than C and Rust
  on follow-up changes.

The items below are what would close those gaps. Each one says what to change, why (the
evidence from the run), where (file references checked on 2026-12-11), its size (S, M or L)
and the eval metric it should move. File references point at the code as of that date, so
check them before acting.

The parallel proof cache, signature-aware recompilation, and affected-test runner
already cover much of the proving side of iteration speed. The items below do not repeat
them. See [What the proof-cache and incremental work already covers](#what-the-proof-cache-and-incremental-work-already-covers).

## Summary

| # | item | gap it closes | size | status |
|---|---|---|---|---|
| G1 | Emit the LLVM facts bedrock already proves (`noalias`, `inbounds`, `nuw`/`nsw`, `llvm.assume`) | code speed: vectorization, loop optimization | M | done except `llvm.assume` |
| G2 | Target CPU selection and per-function target features with runtime dispatch | code speed | M | done |
| G3 | Portable SIMD vector types and lane operations, plus typed target intrinsics | code speed: the 2–3x gap | L | portable part done (7fd43ab); target intrinsics open |
| G4 | Bulk slice operations: copy, move, fill, compare | code speed: lru, copies | S | done |
| G5 | Static constant data | code speed: table-driven code on short inputs | M | done (`define-const`) |
| G6 | Bit intrinsics: ctz, clz, popcount, bswap, rotates, 128-bit multiply | code speed: UTF-8, varint, hashing | S | done |
| G7 | Prefetch | code speed: hash tables, large-table counter | S | done |
| G8 | Inlining and branch-weight controls | code speed: hot loops | S | done |
| G9 | Safe concurrency building blocks: once-init slots, AtomicPtr arrays, cache-line alignment, memory orderings, non-suspending EBR views | code speed and safety: counter & page-cache needed `unsafe` | M | done (`OnceBox`, `#:align`, `#:order`, auto-drop `AtomicPtr (Shared T)`, `#:no-suspend` views) |
| G10 | Allocation: arenas and pools for agents, uninitialized allocation, a faster std HashMap | code speed: lru, distinct | M | partial (`with-arena`, `ptr-alloc-uninit`/`bytes-uninit` done; pool & SwissTable HashMap open) |
| G11 | Raise the 64-specialization cap | expressiveness: shared code across exports | S | done |
| I1 | Proof diagnostics with counterexamples and fix hints | failed builds | M | done |
| I2 | Remove the papercuts agents hit on almost every task | failed builds, turns | M | done (`eta-expand`, `ignore`, `clamp`, ANF/Tier-1) |
| I3 | More Tier-1 rules so common facts skip Z3 | build time | M | done |
| I4 | Fast development native build | build wait | M | done (`--dev`, per-function/incremental `.zo`) |
| I5 | Warm compile server for `build.sh` | build wait | M | done (`bedrock/daemon.rkt`) |
| I6 | Fix bugs the agents found | failed builds, `unsafe` | S–M | done (`handle`/closure, split-field `let-view #:mut`, `--sanitize -g`, `atomic-ptr-load` soundness) |
| I7 | Agent docs: document what exists and the speed idioms | turns, `unsafe`, code speed | S | speed features documented |
| E1 | Eval changes that can show where bedrock should win | measurement | M | open |

None of the speed items has been measured on the eval benchmarks yet; each one's **Metric**
still applies. `tests/test-perf-prims.rkt` checks them for correctness (model, interpreter and
native code agree) and checks the emitted IR.

## Speed of generated code

### G1. Emit the LLVM facts bedrock already proves

**What.** `compiler/llvm-emit.rkt` emits no `inbounds`, `nuw`, `nsw` or `noalias`, by
design. Invariant 6 in the file header says so, and `c-ptradd` at about line 618 carries
the note "NO `inbounds` attribute!". Bedrock proves exactly the facts that make these
attributes safe:
- Every slice index is proved in bounds, so the address computations can be `inbounds`.
- Index arithmetic in a proved range cannot wrap, so it can be `nuw` or `nsw`.
- A `(Mut …)` borrow is exclusive, and a slice parameter cannot alias another live borrow
  of the same memory, so those parameters can be `noalias`.
- `#:requires` facts can become `llvm.assume`.

**Why.** LLVM's loop vectorizer, LICM, induction-variable analysis and alias analysis all
need these facts. Without `noalias`, an `in`/`out` slice pair gets runtime overlap checks
or no vectorization at all. Without `nuw`/`nsw`, scaled induction variables (`i*8`) block
loop strength reduction and vectorization.

C cannot emit these facts safely and Rust emits them all the time. This is the item only
bedrock can claim: proofs that buy speed rather than only safety. The bedrock agents also
worked around missing vectorization by hand. The tlv agent wrote a Python generator
(`bench/gen.py` in its workspace) to unroll byte-sum trees so that LLVM would vectorize
them.

**How.**
- Carry "proved in bounds" and "proved no-wrap" flags from the checker through `lower.rkt`
  into Core IR (`c-ptradd`, the arithmetic nodes).
- Carry "exclusive borrow" into function parameters.
- Emit the attributes only where those flags are set.
- Keep a `--no-ub-attrs` switch so results can be compared for correctness and speed.
- Run the eval's hidden tests and sanitizer passes on all stored bedrock solutions with
  the switch on and off.

**Where.** `compiler/llvm-emit.rkt` (header invariant 6, `c-ptradd`, function signature
emission near line 824), `compiler/lower.rkt`, `compiler/core-ir.rkt`, and
`checker/obligations.rkt` for the facts.

**Size.** M. The risk is soundness, so every attribute needs a proof fact behind it.

**Metric.** Bedrock speed vs the C reference on the eval benchmarks, before and after,
with no change in test results.

**Status: done except `llvm.assume`.** Header invariant 6 of `llvm-emit.rkt` now allows a
fact only where a proof backs it:
- Slice, array, SIMD and `load-le` element addresses go through a new Core IR node,
  `c-elemaddr`, emitted as `mul nuw nsw` + `getelementptr inbounds`. Only proved accesses
  use it; `prefetch`, whose index is unproved, keeps the plain `getelementptr`.
- `+! -! *!` (proved not to wrap) lower to `add`/`sub`/`mul` `nuw` (unsigned) or `nsw`
  (signed). Wrapping `+ - *` stay plain.
- Pointer parameters of internal functions get `noalias` when the parameter is `Mut`, or a
  `Ref` to a type with no interior mutability (no atomics, cells or `Shared`). Exported
  functions get none, because their C callers are not checked.
- `--no-ub-attrs` turns all of it off. `--unknown=trap` turns it off too, since that mode
  only records unproved obligations and inserts no check.

Not done: `#:requires` as `llvm.assume`, and the eval runs with the switch on and off.

### G2. Target CPU selection and per-function target features

**What.** The driver passes clang only the optimization level, debug and sanitizer flags
(`compiler/driver.rkt`, `base-flags`, about line 550). There is no `-march`/`-mcpu`, so
code is built for baseline x86-64 with SSE2.

Two pieces are needed:
- A `--cpu` option taking `x86-64-v2`, `x86-64-v3`, `x86-64-v4` or `native`, recorded in the
  audit report.
- Per-function targets: a `#:target "avx2,bmi2"` option on `define-fn` that emits LLVM's
  `"target-features"` function attribute, plus a `cpu-has?` builtin (cpuid in the C
  runtime) so one binary can pick a path at run time.

**Why.** Every C and Rust agent built separate AVX2 and AVX-512 versions and picked one at
run time. Even without intrinsics, plain loops built with AVX2 auto-vectorize much better
than with SSE2.

**Where.**
- `compiler/driver.rkt`: `base-flags` and the `#:opt-level` parameters.
- `compiler/llvm-emit.rkt`: function attributes.
- `compiler/c-runtime.rkt`: cpuid.
- `bin/lang-maker`: the option.

**Size.** M. The `--cpu` option alone is S.

**Metric.** Speed on the throughput benchmarks: base64, adler32, distinct, tlv
checksummed, varint.

**Status: done.** `--march` (7fd43ab) selects the CPU for the whole program. New:
- `#:target avx2`, `#:target (avx2 bmi2)` or `#:target x86-64-v3` on `define-fn` emits
  `"target-features"` on x86. AArch64 supports `arm-crc32` and `arm-pmull`.
- `(cpu-has? avx2 ...)` reads `bedrock_cpu_features()`, a C-runtime word filled once from
  `__builtin_cpu_supports` on x86. AArch64 builds fold feature tests using the selected
  Clang target and CPU. Tests for other architectures fold to false. The model and
  Core IR interpreter always take the portable path.
- The checker makes the dispatch safe. A `#:target F` function has an implicit
  `#:requires (cpu-has? F)`, proved against one symbolic `__cpu_features` word, so a call
  must sit under a matching `cpu-has?` test or inside a function with the same target. A
  level such as `x86-64-v3` stands for the features it includes, both when tested and when
  required.
- Lowering rejects a call that passes a 256-bit vector between functions with different
  targets, since the two sides would use different registers.

### G3. Portable SIMD with typed intrinsics

**What.** Add fixed-width vector types, for example `(Simd u8 32)` and `(Simd u64 8)`,
lowered to LLVM vector types. They need:
- loads and stores from slices, with the bounds proved like any slice access;
- lane-wise arithmetic, comparisons that produce masks, select, and reductions;
- shuffles and byte permutes: `pshufb`, `vpermb`;
- `movemask`, compress and expand (VBMI2);
- carry-less multiply (`pclmulqdq`/`vpclmulqdq`) and widening multiply-add.

Target-specific operations should be typed primitives gated by the function's `#:target`
(G2), not raw `unsafe` calls.

**Why.** This is most of the gap. Examples:
- UTF-8 mixed validation: bedrock 20.6x the reference vs C 78.9x.
- varint decode: 2.0x vs 12.0x.
- distinct all-distinct: 3.3x vs 15.1x.
- FNV-1a on 4 MiB: 1.0x vs 9.9x. The C agent bit-sliced FNV across AVX-512 lanes; the
  bedrock agent "found no way" to speed it up.
- CRC32 follow-up: C and Rust used VPCLMULQDQ at 50–110 bytes/ns; bedrock used
  table-driven code at about 6.4 GB/s.

**Where.** New types in `checker/elaborate.rkt`, `surface-parse.rkt` and `ast.rkt`;
lowering in `compiler/lower.rkt`; emission in `compiler/llvm-emit.rkt`; the model and
interpreter in `model/runtime.rkt` and `compiler/core-interp.rkt`, so tests and proofs
still run.

**Size.** L. Start with the operations the eval tasks needed: byte shuffle, compare to
mask, movemask, wide loads and stores, carry-less multiply.

**Metric.** Bedrock speed geomean reaching the C and Rust agents' geomean.

**Status: portable part done in 7fd43ab.** That commit added `(Simd T N)` for 128 and 256 bits:
loads and stores with proved bounds, lane arithmetic, saturating ops, compares to masks,
select, constant shuffles, `simd-movemask`, reductions and bitcasts. The agent guide now
documents it. Still open: 512-bit vectors, variable byte permutes (`pshufb`/`vpermb`),
compress and expand, carry-less multiply, and widening multiply-add. These can now be gated by
`#:target` (G2).

### G4. Bulk slice operations

**What.** Add four primitives:
- `slice-copy!` for non-overlapping slices, proved by the borrow rules;
- `slice-move!` for slices that may overlap;
- `slice-fill!`;
- `slice-equal?` / `slice-compare`.

They lower to `llvm.memcpy`, `llvm.memmove`, `llvm.memset` and `bcmp`/`memcmp`, with
lengths proved. `llvm.memcpy` is already emitted for struct copies (`llvm-emit.rkt` about
line 639), but no surface form reaches it for slices. Neither `std/vec.rkt` nor the guide
has a bulk copy.

**Why.** The lru agent's value copies compiled to 16-byte moves while glibc `memcpy` uses
AVX, which made large-cache hits about 1.4x slower than its C comparison. Every byte-level
task loops by hand.

**Where.** `checker/elaborate.rkt`, `compiler/lower.rkt`, and `std/vec.rkt` for helpers.

**Size.** S.

**Metric.** The lru benchmarks (bedrock 0.71–0.81x vs C 0.94–1.38x).

**Status: done.** The forms are `(slice-copy! dst doff src soff k)`,
`(slice-move! s doff soff k)`, `(slice-fill! s off k v)`, `(slice-equal? a aoff b boff k)` and
`(slice-compare a aoff b boff k)`:
- Each range is proved as `off <= n` and `k <= n - off`.
- `slice-copy!` takes a `Mut` destination and a source the borrow checker proves disjoint.
  `slice-move!` works within one `Mut` slice.
- They lower to `llvm.memcpy`, `llvm.memmove`, and `llvm.memset` (bytes) or a store loop,
  and `memcmp` (an inline loop on wasm). `slice-compare` returns -1/0/1 on `u8` slices.

`std/vec.rkt` helpers are not added; `vec-with-slice` gives the slices.

### G5. Static constant data

**What.** Add a `define-const` / `define-table` form whose value is computed at compile
time (macros can already build the values), emitted as `private unnamed_addr constant`
globals and read as `(Ref (Array T n))` or a slice.

**Why.** The CRC32 follow-up built its 9 KB of tables with a compile-time macro, but bedrock
has no static data, so every call copied the tables onto the stack. Inputs under about 256
bytes ran slower than C. Base64, UTF-8 and hashing code all want lookup tables.

**Where.** `compiler/llvm-emit.rkt` (globals section next to the declarations near line
844), `compiler/lower.rkt`, `checker/elaborate.rkt`.

**Size.** M.

**Metric.** `adler32_4096x37B`-style short-input benchmarks, and a CRC32 benchmark worth
adding.

**Status: done.** `define-const` supports compile-time constant scalars, arrays, and plain
structs/unions emitted as LLVM constant globals (and scalar `define-const` values are
available inside `#:requires`/`#:ensures`).

### G6. Bit intrinsics

**What.** Add `ctz`, `clz`, `popcount`, `bswap`, `rotl`, `rotr` and a 64x64→128-bit
multiply (`mul-hi` or a `u128` type). They lower to `llvm.cttz`, `llvm.ctlz`, `llvm.ctpop`,
`llvm.bswap`, `llvm.fshl`/`llvm.fshr` and an `i128` multiply.

Only `load-le` / `load-be` exist today (`checker/elaborate.rkt`). Byte swapping is lowered
internally for `load-be` (`compiler/lower.rkt` about line 579) but is not exposed.

**Why.** UTF-8 (find the first non-ASCII byte), varint (length from leading zeros),
distinct and hashing (folded multiply, bit tricks) all use these, and the C and Rust agents
used them. Writing them by hand costs both speed and proof effort.

**Where.** `checker/elaborate.rkt`, `surface-parse.rkt`, `compiler/lower.rkt`,
`compiler/llvm-emit.rkt`, and the model in `model/runtime.rkt`.

**Size.** S.

**Metric.** varint and UTF-8 benchmarks.

**Status: done.** `ctz`/`clz`/`popcnt` came in 7fd43ab. Now `(bswap x)` (16/32/64 bits),
`(rotl x k)` / `(rotr x k)` (funnel shifts, `k` modulo the width, so no proof is needed) and
`(mul-hi x y)` (high half of the double-width product, signed or unsigned) are also available.
The IEEE CRC update `crc32-ieee` takes an unsigned 8-, 16-, 32- or 64-bit data word.
Carryless multiplication uses `clmul32` for a 64-bit result and `clmul64` for two
64-bit result lanes. The SQLite frame checksum in `sqlite/crc32.rkt` uses these
primitives to fold independent lanes with PMULL or PCLMULQDQ.

### G7. Prefetch

**What.** Add `(prefetch s i #:write? #f #:locality 3)`, lowered to `llvm.prefetch`. A
prefetch cannot fault, so it needs no proof, though requiring `i` in bounds keeps intent
clear.

**Why.** The counter agent could not close a 1.2–1.7x gap on large tables and blamed the
missing prefetch. Its workarounds (batched and ring look-ahead loads) did not fully make up
for it. On the 1M-key counter benchmark, bedrock reached 1.70x vs C 11.6x and Rust 8.0x.

**Where.** `checker/elaborate.rkt`, `compiler/lower.rkt`, `compiler/llvm-emit.rkt`.

**Size.** S.

**Metric.** `add_4M_1M_keys_4_threads`, distinct.

**Status: done** as `(prefetch s i)` and `(prefetch-write s i)`, with locality 3 and any
index (no proof). No `#:locality` option yet.

### G8. Inlining and branch-weight controls

**What.** Add `#:inline always` / `#:inline never` on `define-fn` (emitting `alwaysinline`
/ `noinline`), plus `likely` / `unlikely` (`llvm.expect`) and `#:cold`.

**Why.** The distinct follow-up lost 40% in a hot loop because LLVM inlined a function with
a single caller and spilled registers. The agent fixed it by adding a dummy second call
site. Nothing like this is in the emitter today: `grep noinline compiler/` finds nothing.

**Where.** `surface-parse.rkt`, `ast.rkt` (the `d-fn` options), `compiler/llvm-emit.rkt`.

**Size.** S.

**Status: done.** `#:inline always|never` and `#:cold` on `define-fn` become `alwaysinline` /
`noinline` / `cold` (carried as `fn-attrs` in `d-fn` and in a `c-fn` attribute table).
`(likely c)` / `(unlikely c)` lower to `llvm.expect.i1`, and the checker sees through them.

### G9. Safe concurrency building blocks

**What.**
- **Once-init slot.** Add a safe slot that is allocated on first use (`OnceBox` /
  `atomic-ptr-init-once!`) and a vector of such slots, so a lazily allocated, segmented
  table needs no `unsafe`. `AtomicPtr` and `atomic-ptr-new/load/store!/cas!/swap!` already
  exist (`checker/elaborate.rkt` about lines 1988–2033) alongside `epoch-load` /
  `epoch-retire`, but the agent guide does not mention them (see I7). Check whether they
  already cover this case.
- **Field alignment.** Add `#:align 64` on struct fields, or cache-line padding. The
  counter agent padded by hand with eight dummy `u64` fields (`p0`…`p7`, `q0`…`q7`).
- **Memory orderings.** Add relaxed, acquire and release next to the current acq_rel
  operations. This is free on x86 for read-modify-write operations, but it matters on ARM
  and for plain loads and stores.

**Why.** The counter task is where bedrock's threading story should have shone. The agent
wrote correct, race-free code (TSan-checked), but it needed 11 `unsafe` blocks
(`ptr-alloc`, `ptr-write!`, `slice-from-raw-parts`) for lazily allocated segments, and the
result was slower than C and Rust.

**Where.** `checker/elaborate.rkt`, `checker/ownership.rkt`, `compiler/lower.rkt` (atomic
cells, about line 411), `layout.rkt` (alignment), `std/`.

**Size.** M.

**Metric.** `unsafe` count in concurrent solutions, counter benchmarks.

**Status: done.** Landed across the language and stdlib:
- `OnceBox` (`bedrock/std/once.rkt`): safe thread-safe once-initialized heap cell with
  `once-box-new`, `once-box-set!`, `once-box-get-or-init` view, `once-box-with-ref`, and
  `once-box-with-mut`.
- `#:align N` on `define-struct` and struct fields (emitted to both LLVM alignment and C
  headers).
- Explicit `#:order` (`relaxed`, `acquire`, `release`, `acq-rel`, `seq-cst`) on atomic
  primitives.
- Automatic EBR drop for `(AtomicPtr (Shared T))` (and `atomic-ptr-load`/`store!`/`cas!`
  soundly gated behind `unsafe`), removing all manual `unsafe` drop hooks from
  `sqlite/page-cache.rkt` (now 0 `unsafe` blocks), `sqlite/cow-pager.rkt`, and
  `sqlite/mvcc.rkt`.
- Non-escaping non-suspending closures/views `(Fn #:no-suspend ...)` and
  `(define-view ... #:no-suspend)`, checked under `in-epoch? = #t` so zero-refcount EBR
  borrows (`node-cache-with-ref`, `cow-pager-with-bnodes`) work in 100% safe Bedrock.

### G10. Allocation

**What.**
- Make arenas (`with-arena` exists, see `checker/effects.rkt`) and a size-class pool easy to
  find and use in std.
- Add an uninitialized allocation for buffers that are fully written before they are read
  (today `c-runtime.rkt` zeroes allocations with `memset`, at about lines 106 and 169).
- Speed up the std `HashMap`, for example with SwissTable-style groups once G3 exists.

**Why.**
- The Rust lru agent's per-cache size-class pool cut instructions and cache misses by
  about 15%.
- The distinct agents in all three languages wrote their own hash tables.
- The bedrock lru solution stored values as `(Vec (Vec u8))` with a std `HashMap` and ran
  at 0.71–0.81x the reference.

**Where.** `std/hashmap.rkt`, `std/vec.rkt`, `compiler/c-runtime.rkt`, the arena code in
the checker and lowering.

**Size.** M.

### G11. Raise the specialization cap

**What.** `specialize-program` caps each function at 64 instances
(`compiler/specialize.rkt` about line 417, `#:max-instances 64`). Make the cap
configurable or much higher, and make the error name the function and the instantiations
that pushed it over.

**Why.** The distinct follow-up shared its hash-table code between two exports and two
hash functions through closure specialization and nearly hit the cap. Sharing code this way
is exactly what made bedrock follow-ups clean (the varint follow-up took 273 s, against
842 s for C and 733 s for Rust).

**Size.** S.

**Status: done.** Lifted closures and `#:call` handlers are now deduplicated by
alpha-canonical structure (respecting lexical abort retagging), `register-concrete-type!`
threads `active-stack` so generic `#:drop` polymorphic recursion is caught directly, and
there is no fixed default per-function cap (an auto-scaled total runaway-DAG guard protects
against exponential DAG blowup). `--max-specializations N` (or
`BEDROCK_MAX_SPECIALIZATIONS=N`) sets an optional per-function cap with diagnostics naming
the function and recent instances, and `--max-specializations unlimited` disables the
runaway guard. On `sqlite/core_bridge.rkt`, deduplication reduced total specialized
functions from 3,275 to 2,165 (`LoadBNode_handler` 100→3, `LoadKBNode_handler` 56→3,
`Track_handler` 58→2, `bnode-get-span-loaded` 57→6, `hashmap-find-slot` 24→9,
`vec-with-ref` 63→43).

## Iteration speed

### What the proof-cache and incremental work already covers

Already landed:
- persistent Z3 processes;
- obligations proved in parallel (`$BEDROCK_SMT_JOBS`, default the core count up to 8);
- a cache file per proved obligation that can be shared across worktrees and agents
  (`$BEDROCK_PROOF_CACHE_DIR`);
- cache keys that stay the same when a local is renamed;
- signature-aware recompilation, so body-only edits do not recompile dependents;
- an incremental test runner that reruns only affected tests.

Measured on 2026-12-11 on the 4-core container, with `bin/lang-maker build --profile` on
the agents' final solutions (before those changes):

| build | total | load | Z3 | lower | clang |
|---|---|---|---|---|---|
| utf8 solution, cold | 3.30 s | 2.81 s | 2.33 s (43 calls, max 173 ms) | 74 ms | 161 ms |
| utf8 solution, no change | 0.35 s | 67 ms | 0 | 135 ms | 96 ms |
| utf8 solution, comment-only edit | 0.61 s (0.88 s wall) | 425 ms | 0 (43 cache hits) | – | – |
| lru solution, cold | 3.73 s | 2.97 s | 2.42 s (56 calls) | 202 ms | 482 ms |
| lru solution, no change | 0.81 s | 144 ms | 0 | 200 ms | 386 ms |

The proof work inside `load` is the cold cost, which is the part parallel Z3 runs concurrently.
After that, `lower`, clang at `-O3` and Racket startup (about 0.4 s for `racket -e
'(void)'`) remain.

### I1. Proof diagnostics with counterexamples and fix hints

**What.** When Z3 refutes an obligation:
- print the obligation in source terms;
- print a counterexample from the model, for example `j = 18446744073709551615, n = 0`;
- name the facts that were in scope;
- give a hint for the common causes:
  - bind a call result with `let` before using it in an index;
  - add a `#:requires`;
  - strengthen the loop invariant;
  - use `+` (wrapping) rather than `+!` if wrapping is intended.

The SMT checker already returns the model from the solver (`values verdict model-or-#f`).

**Why.**
- Bedrock agents had 22 failed builds on fresh tasks and 9 on follow-ups, against 2/0 for
  C and 4/0 for Rust.
- Proof refutations ("refuted") were the most common bedrock build error in every session
  transcript.
- Follow-ups took bedrock agents longer to reach a passing test (median 574 s vs 328 s and
  332 s).

**Where.** `checker/obligations.rkt`, `checker/smt.rkt`, error formatting in the checker.

**Size.** M.

**Metric.** Failed `./build.sh` calls, time to the first passing test.

**Status: done.** `bedrock/checker/smt.rkt` formats source-level Z3 counterexamples
(`format-counterexample`), in-scope facts, and targeted fix hints on proof refutation.

### I2. Remove the papercuts agents hit on almost every task

**What.** The language guide has a list of workarounds, and agents still tripped on them.
Each costs a failed build and a turn:
- **Named functions are not values.** Agents must write `(lambda ([k : (Ref u64)])
  (hash-u64 k))` to pass `hash-u64`. Allow a named function wherever a function value is
  expected (eta-expand automatically).
- **Unused results must be bound** (`(let ([_x …]) (void))`). Add `(ignore e)`, or allow
  discarding results in statement position.
- **No `min`/`max`/`clamp`.** Agents wrote their own with `#:ensures`. Add them as
  builtins with the ensures facts.
- **Call results must be let-bound before index arithmetic.** For example, `(bitand (mix k)
  mask)` was refuted until `[h (mix k)]` was bound. Convert expressions to A-normal form
  before generating obligations, so the solver sees the call result's ensures facts either
  way.
- **Mask bounds.** `(bitand x (- m 1)) < m` for a power-of-two `m` is a Tier-1 rule
  candidate (see I3).

**Where.** `checker/elaborate.rkt`, `checker/obligations.rkt`, `surface-parse.rkt`, `std/`.

**Size.** M (each sub-item is S).

**Metric.** Failed builds, turns.

**Status: done.** Automatic eta-expansion for named function references (`eta-expand-fn-ref`),
`(ignore e)`, `(clamp x lo hi)`, and Tier-1 mask/bound rules are implemented.

### I3. More Tier-1 rules

**What.** Tier 1 (constant and exact rules) discharged 48 of 91 obligations for the utf8
solution and 159 of 227 for lru. The rest went to Z3 at about 55 ms each. Mine the
obligations that reach Z3 across the stored eval solutions for common shapes and add rules
for them, for example:
- mask bounds;
- `i < n` from loop bounds plus a constant offset;
- monotonic `min`;
- `sub-slice` lengths.

**Where.** `checker/smt.rkt` (tiering), `checker/obligations.rkt`.

**Size.** M.

**Metric.** Z3 calls per build, cold build time.

**Status: done.** `bedrock/checker/smt.rkt` implements Tier-1 fast-path algebraic/bound
rules (`tier1-ule?`, `tier1-ult?`, `tier1-const-ub`, `tier1-const-slack`, complementary
branch guards) discharging common slice/loop/mask obligations before Z3.

### I4. Fast development native build

**What.** Add a `--dev` build mode:
- `-O1` instead of `-O3`;
- skip the header and audit outputs unless asked;
- later, cache LLVM IR or objects per function by content hash, so an edit recompiles one
  function.

Release and benchmark builds keep `-O3`.

**Why.** On a warm build, `lower` plus clang is 230–590 ms, most of the total once proofs
are cached. Agents ran `./build.sh` a median 26 times per session and waited 95 s in total.

**Where.** `compiler/driver.rkt` (the opt-level and `#:opt-level` parameters, about lines
494, 638, 667 and 779), `bin/lang-maker`.

**Size.** M.

**Metric.** Agents' total wait on `./build.sh`, the eval's "rebuild after a one-line edit".

**Status: done.** `--dev` (`-O1`) is wired into `bin/lang-maker build` and `Makefile`
(`make dev`), alongside incremental `.zo` compilation.

### I5. Warm compile server

**Status:** **Implemented** (`bedrock/daemon.rkt` + `bin/lang-maker daemon start|stop|status|serve`,
plus automatic routing when `.bedrock-daemon.json` is present or `BEDROCK_DAEMON=1`). Uses pure
POSIX FIFO IPC (sandbox-safe), attaches preloaded compiler modules into per-build namespaces,
pre-warms the persistent Z3 pool, and auto-invalidates if any `bedrock/**/*.rkt` changes on disk.

**What.** Run a long-lived `lang-maker` daemon per workspace that keeps the compiler loaded
and the Z3 pool warm, with `build.sh` talking to it over a socket. This removes Racket
startup (about 0.4 s) and the module load from every build.

**Why.** It saves the same fixed cost on each of the roughly 26 builds an agent runs per
session. It also helps the incremental test runner.

**Size.** M.

### I6. Fix bugs the agents found

- **`handle` inside a function with closure parameters is reported as an unhandled
  effect** (distinct follow-up). **Fixed:** M2b/I3 lexical abort retagging (`retag-aborts` +
  `closure-boundary`) resolved `handle` inside `#:forall` and closure-taking functions; an
  remaining `e-let-view` `view`-expr omission in `specialize.rkt`/`lower.rkt` was also fixed.
- **Two nested `let-view #:mut` borrows of different fields of one struct are rejected**
  ("place is exclusively borrowed", `checker/ownership.rkt` about line 87). **Fixed** in M2b.
- **`--sanitize address|thread` with `-g` produces invalid IR** ("expected '{' in function
  body"). Agents want debug info under sanitizers. Look at the debug-metadata path in
  `compiler/llvm-emit.rkt` with sanitizer flags. **Fixed:** the driver used a regex to add
  the sanitizer attribute after the function's `!dbg` attachment. The emitter now writes it
  with the other function attributes, before `!dbg`.
- **`set-field!` through a `Ref` is rejected** with "cannot write or take Mut borrow of
  shared Ref". This is correct, but the message should say what to do instead: take
  `(Mut …)`, or use an atomic or cell.

**Size.** S–M each.

### I7. Agent docs

**What.** The agent guide (`eval/lang-guides/bedrock.md`, also shipped as
`docs/bedrock-guide.md` in eval workspaces) should cover:
- `AtomicPtr`, the epoch operations, arenas, and when `unsafe` is the right tool;
- how to get vectorized code today: how the proof facts reach LLVM, how to unroll with
  Racket macros inside bedrock rather than an external generator, and which loop shapes
  vectorize;
- each new feature from this list as it lands: bulk operations, static tables, bit
  intrinsics, SIMD, prefetch, inlining controls.

**Why.** The counter agent used raw pointers where `AtomicPtr` may have done. The tlv agent
wrote a Python code generator. Agents rediscovered the same workarounds in every session.

**Size.** S per feature.

**Status: speed features documented.** The guide now has bit operations, bulk slice
operations, a "Making it fast" section (how proofs reach LLVM, hints, SIMD with a checked
example, `#:target` + `cpu-has?`, arenas, build options) and the `AtomicPtr` operations. The
`--sanitize` + `-g` entry is gone from its known-bug list. Still open: the epoch operations,
when `unsafe` is the right tool, unrolling with macros, and which loop shapes vectorize.

## Measurement

### E1. Eval changes that can show where bedrock should win

The first run had a ceiling: C and Rust agents also solved everything, so bedrock's safety
had nothing left to improve. To test the claim:
- **A weaker model.** Run Sonnet or Haiku, where C agents fail some of the time.
- **Larger tasks across several modules.** Bugs then come from code interacting, not from
  a single function.
- **A tighter time or turn budget,** so "correct by the deadline" counts.
- **Three or more trials per cell.** One trial gives a 95% interval of 61–100% on a 6/6
  solve rate.
- **A hidden-test check at the first passing public test,** so "time to correct" is
  measured directly. The eval already records time to the first passing `./test.sh`.
- **An I/O or effects task with its own harness.** Effects cannot cross the C ABI, so the
  current harness cannot test them.

After each group of items above lands, rerun the same eight tasks with the same harness and
compare these report rows:
- speed vs the C reference;
- failed `./build.sh` calls;
- time to the first passing `./test.sh`;
- the agents' total wait on `./build.sh`;
- `unsafe` blocks.
