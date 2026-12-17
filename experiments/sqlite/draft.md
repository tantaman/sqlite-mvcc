Reading the design doc (it's large), then I'll lay out a DSL split for an MVCC SQLite.

I'd split it into **six DSLs**, plus one general-purpose surface language for the code that is just algorithms. MVCC would be a library, not a DSL.

SQLite already works this way at build time. Lemon generates its parser, and separate generator scripts produce the opcode tables, the keyword hash and the pragma table. Most of the DSLs below replace one of those generators with a macro library. The difference is that the generated code passes the kernel checker and runs in the Racket model.

## The DSLs

| Language | Replaces in SQLite | What you declare | What it generates, and what it buys |
|---|---|---|---|
| `db/format` | B-tree page and cell parsing, the record format, varints, WAL frames | Byte layouts with count and offset fields, varints, checksums | Decoders that abort with `Corrupt`, plus page builders and fuzz targets. It's `define-frame` from example 2 grown up: every access into a corrupt file is proven in bounds. |
| `db/grammar` | Lemon, the keyword hash | Tokens, keywords, the grammar with typed actions | Parse tables built in Racket while macros expand, so there's no separate tool. The parser builds the syntax tree in a per-statement arena. |
| `db/vm` | vdbe.c and the opcode generator | Each opcode's operands (register, cursor, jump, constant), its flags and its body | The dispatch loop, a bytecode verifier that runs when a statement is prepared, EXPLAIN output and the Racket model, all from one source so they can't drift apart. |
| `db/func` | func.c, date.c, json.c, collations | Each function's arity, type coercion, NULL handling and determinism; aggregates as step and final | Wrappers, the function registry and differential tests against real SQLite. `#:deterministic` is checked, not just declared: such a function may not perform `Clock` or `Random`, so it's safe inside an index expression. |
| `db/rewrite` | The query flattener and other rewrites in select.c and where.c | Rewrite rules: pattern, guard, replacement | The matching code, plus an automatic test per rule: build a random database, run the query before and after the rewrite, compare. Rules can only produce wrong answers, never unsafe code, which is why each one gets its own test. |
| `actor` | Nothing; SQLite has no equivalent | An actor's state, its message types and where it may suspend | A fixed-size state machine, a mailbox, and a deterministic simulator inside the Racket model. The design's Concurrency section describes a runtime but no surface syntax; this would be it. |

**Plain code in a general surface language:** the B-tree, MVCC, the planner's cost search, the step that turns a plan into bytecode, the page cache and the C API. Bedrock plus variants, `match` and local inference would do. A DSL earns its place only where a declaration replaces a lot of repetitive code and produces more than one output.

**Later and optional:** `db/sql` for statements known at build time. Its macro runs the planner's Racket model while macros expand and inlines the `db/vm` opcode bodies one after another. That gives one fused native loop, as in example 2, with the same semantics as the interpreter because both come from the same opcode definitions.

**One `db/vm` detail.** Operands come from memory, which the solver can't see, so the verifier can't hand the interpreter a proof. One fix is a comparison per operand. The other is to round the register file up to a power of two and mask each operand. The bitvector solver proves a masked operand is in bounds, which leaves one check per statement instead of one per operand. The verifier guarantees the mask never changes a valid operand.

## Where MVCC lives

The Concurrency section already points this way ("pushes storage toward multi-version designs"). Three choices make MVCC fall out of the existing design:

1. **Storage is copy-on-write B-trees of immutable pages.**
   - A snapshot is one `(Shared Root)`.
   - BEGIN is an epoch scope plus `retain`, which costs one atomic increment.
   - Old versions are freed by reference counts. Shared data has no cycles, so counting reclaims everything and no vacuum is needed.
2. **Each connection is an actor.**
   - It owns its VM registers, cursors, prepared statements and a private write set. The write set maps keys to records or deletion markers; it holds logical changes, not pages.
   - Reads merge the write set over the snapshot.
   - An interactive transaction waiting for the client's next statement is just an actor suspended between messages. Everything it holds is either owned or reference-counted, so the existing rules already cover it.
3. **One commit actor owns the only mutable shared value: the current root.** It:
   - checks each transaction for conflicts;
   - applies the write sets by copying the changed path, many transactions per new root and per fsync;
   - appends to the commit log;
   - publishes the new root.

```
 sqlite3_step ──► [connection actor]  ── commit ──►  [commit actor]
                   owns: registers, cursors,           checks conflicts, applies
                   write set, read set   ◄─ ok/conflict ─ write sets to a new root,
                   holds: snapshot root                logs, publishes the root
                            │                                │
                            ▼                                ▼
               immutable copy-on-write B-trees (shared pages, reference-counted)
```

**Conflict rules.** I'd make serializable the default, since that's what SQLite guarantees today.

- **Write–write:** the first transaction to commit wins. The check also runs at write time, so the loser fails early.
- **Read sets:** a writing transaction records the keys and key ranges it read. At commit, it checks that nothing committed after its snapshot wrote into them, as Silo and Hekaton do.
  - The check compares the snapshot tree with the current tree. Unchanged subtrees are the same pointer, so only keys in changed leaves are compared.
  - Conflicts are per key, not per page. That's the main gain over SQLite's BEGIN CONCURRENT branch, which detects conflicts per page. There, two transactions appending to the same table usually conflict on its last leaf.
- **Read-only transactions** record nothing and never fail. Commits are serializable in commit order, so a snapshot is a consistent prefix of that order.

**The effect system does real work here.**

| Effect | Kind | Performed by | Handled by |
|---|---|---|---|
| `Corrupt` | abort | `db/format` decoders | The statement, which returns SQLITE_CORRUPT |
| `Track` | call | Cursor reads | The transaction: append to the read set, or do nothing |
| `Conflict` | abort | Writes and commit | The transaction, which returns a busy-snapshot error; the app retries |
| `Suspend` | resumable | Page misses, waiting for the client, waiting for commit | The scheduler |

- **`Track`.** The specializer makes two copies of the VM loop, and the no-op copy contains no tracking code. Because `Track` is in the cursor's signature, no read path can skip it by accident; turning tracking off is visible at the handle site.
- **D3 stops hurting.** The VM needs cursors that persist between opcodes, and D3's second-class borrows forbid "cursors holding a page". Because pages are immutable, a cursor can hold reference-counted page handles instead of borrows. That costs one atomic increment and decrement per leaf it moves to, not per row.
- **Yield checks get an answer.** The VM loop checks every N opcodes, the same place SQLite calls its progress handler. This settles one of the Concurrency open questions for this program.

## What the kernel proves and what it doesn't

- **Proven:**
  - Decoding is in bounds.
  - A snapshot's pages can't be used after they're freed.
  - Write sets are private to their transaction.
  - Nothing is held mutably across a suspension.
  - Every read in a tracked transaction reaches the read set.
- **Not proven:**
  - Serializability, which is a statement about every possible history and needs quantifiers.
  - The conflict-check logic.
  - The page cache and epoch coordinator, which use `unsafe` and are audited.
  - Crash-recovery ordering.
- **Tested instead:**
  - Simulations of the actors with a serializability checker over the recorded histories.
  - Disk I/O as an effect, so tests can swap in a disk that fails or crashes.
  - sqllogictest, plus runs against real SQLite for single-connection behaviour.

## What the kernel needs first

- **`f64`:** the types table and Core IR are integer-only, and SQL REAL needs floating point.
- **Tagged unions with `match`:** SQL values, syntax trees, plans and opcodes all need them. The kernel only has structs.
- **`Box` and arenas:** both are listed under Extensions.
- **The concurrency features:** `Shared`, actors, `Suspend` and epochs, currently due after M3 under D13. MVCC is built on them, so they move up.
- **Atomics in Core IR:** for reference counts and swapping the root.

## Decisions this raises

1. **File format.** Keep SQLite's record format, SQL dialect and C API, but not its file format. The file would be copy-on-write pages, a commit log and two alternating header pages, as in LMDB, with import and export tools.
2. **Multiple processes.** SQLite lets several processes share one file. The commit actor lives in one process, so I'd make v1 single-process.
3. **Rowids.** SQLite picks max + 1, so every concurrent insert into a table would conflict. Instead, each transaction would get a range of rowids outside MVCC, like a sequence. Visible change: rowids are no longer dense or in commit order. AUTOINCREMENT changes the same way.
4. **Databases bigger than RAM.** Holding child pages by reference count assumes the tree is in memory. Evicting pages means either pointers that can be swapped back to page numbers or links through a concurrent page cache. Both need `unsafe`, making this the largest unsafe component.
5. **Idle transactions.** A transaction left open keeps old versions alive in memory and on disk, so it needs a timeout policy.

**Build order:** build MVCC first, since it's the riskiest part.
1. `db/format`, the copy-on-write B-tree, MVCC and `actor` behind a plain key-value API, tested by simulation.
2. `db/vm` and `db/func`.
3. `db/grammar` and the planner.
4. `db/rewrite` and the build-time statements.

Should I add this to the design doc as a section on SQLite with MVCC, with these decisions as new rows in Open decisions?
