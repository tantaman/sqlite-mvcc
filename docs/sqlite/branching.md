# Branching, Time-Travel, Diff & 3-Way Merge

MVCC SQLite supports **zero-copy branches**, **immutable named snapshots**, **`AS OF` time-travel queries**, **O(changed-pages) structural diffs**, **3-way `MERGE BRANCH`**, and **branch-safe two-phase GC sweeps** — implemented in zero-unsafe, Z3-verified `#lang bedrock` ([`sqlite/branch.rkt`](../../sqlite/branch.rkt) and [`sqlite/branch-format.rkt`](../../sqlite/branch-format.rkt)) with **no `ListObjectsV2` dependency**.

- **Object storage (`s3://` and `mem://`):** Branches, snapshots, merge bases, and TTL expirations are persisted in `meta/registry` (`LMRG` v2) and shared across nodes.
- **Local POSIX disk & `:memory:`:** SQL-native branching works in-process via zero-copy scratch branches in `DbEngine.local-branches` (on POSIX disk, scratch branches stay isolated from `main` on disk while `MERGE BRANCH` or `PROMOTE BRANCH` into `main` publishes durably).

---

## SQL-native branching, `AS OF` time-travel & 3-way merge

All branch keywords (`BRANCH`, `SNAPSHOT`, `USE`, `RESET`, `PROMOTE`, `MERGE`, `FORCE`, `EXPIRES`, `OURS`, `THEIRS`, `OF`) are **contextual / non-reserved** so existing SQL identifiers and aliases like `FROM t AS of` keep working. Branch and snapshot names accept either bare identifiers or single-quoted strings (`'feat-1'`).

### Branch & Snapshot DDL

```sql
-- Zero-copy fork from current branch, another branch, or a snapshot, with optional TTL
CREATE BRANCH [IF NOT EXISTS] <name>
  [FROM [SNAPSHOT | BRANCH] <src>]
  [EXPIRES IN <n> [SECOND|SECONDS|MINUTE|MINUTES|HOUR|HOURS|DAY|DAYS]];

DROP BRANCH [IF EXISTS] <name>;

-- Switch the active branch for every connection sharing this engine
-- (cannot run inside an open transaction)
USE BRANCH <name>;

-- Immutable named snapshots
CREATE SNAPSHOT [IF NOT EXISTS] <name> [FROM [BRANCH] <src>];
DROP SNAPSHOT [IF EXISTS] <name>;

-- Monotonic reset & fast-forward/force promote
RESET BRANCH [<target>] TO [SNAPSHOT | BRANCH] <src>;
PROMOTE BRANCH <src> [TO <target>] [FORCE];

-- 3-way merge with conflict policy (default: ABORT)
MERGE BRANCH <src> [INTO <target>] [ON CONFLICT ABORT | OURS | THEIRS];
```

- Mutating or switching statements (`CREATE`/`DROP`/`USE`/`RESET`/`PROMOTE`/`MERGE` and `PRAGMA branch_sweep`) return `SQLITE_READONLY` on read-only or `?snapshot=` connections.
- `USE BRANCH`, `RESET BRANCH`, `PROMOTE BRANCH`, and `MERGE BRANCH` return `SQLITE_ERROR` if called inside an active transaction.
- An authorizer (`sqlite3_set_authorizer`) gets the action `SQLITE_MVCC_BRANCH` (1000) for each of these statements, with its keywords, such as `"USE BRANCH"`, and the name of the branch or snapshot. [`sqlite-mvccd`](daemon.md#branch-statements-in-sql) uses it to refuse some of them.
- Other connections may have transactions open while the active branch is switched, reset, promoted onto, or fast-forwarded by `MERGE`. Explicit read-only transactions (`BEGIN READ ONLY` / `DB_READ_ONLY`) keep their snapshot and commit cleanly; a transaction that wrote gets `SQLITE_BUSY_SNAPSHOT` (`DB_CONFLICT`) at `COMMIT` and must be retried, because its reads came from a history the engine is no longer on. On a database file or object storage, `RESET`/`PROMOTE`/fast-forward `MERGE` also bump table and index epochs to fence transactions open in other processes or nodes, so a default read-write `BEGIN` transaction that only read tables may also get `SQLITE_BUSY_SNAPSHOT` at `COMMIT`.
- `MERGE BRANCH <src> INTO <target>` requires `<target>` to be the active branch (defaults to current branch) and cannot merge a branch into itself.

### `AS OF` Time-Travel & Cross-Branch Joins

Query any table at any branch or snapshot without switching branches:

```sql
SELECT * FROM docs AS OF SNAPSHOT 'pre-migration' WHERE id = 42;

-- Cross-branch join comparing main against an experimental branch
SELECT m.id, m.title AS main_title, e.title AS exp_title
FROM docs m
JOIN docs AS OF BRANCH 'exp-1' e ON m.id = e.id
WHERE m.title != e.title;
```

### Introspection, Diff & Merge-Preview Table-Valued Functions

| Table-Valued Function | Arguments | Returned Columns |
| :-- | :-- | :-- |
| `db_branches()` | — | `name`, `parent`, `parent_kind` (`'branch'`/`'snapshot'`/`NULL`), `fork_txid`, `created_at_ms`, `expires_at_ms`, `is_current` (`0`/`1`) |
| `db_snapshots()` | — | `name`, `source_branch`, `txid`, `created_at_ms` |
| `branch_diff(ref_a, ref_b)` | 2 (`@snap` for snapshots) | `kind` (`table_add`, `table_drop`, `table_schema`, `index_add`, `index_drop`, `insert`, `delete`, `update`), `table_name`, `rowid`, `old_row` (JSON or DDL SQL), `new_row` |
| `branch_merge_preview(src [, target])` | 1 or 2 (`target` defaults to current) | `status` (`clean`, `ddl`, `convergent`, `conflict`), `table_name`, `rowid`, `base_row`, `ours_row`, `theirs_row` |

```sql
-- Preview conflicts before merging
SELECT status, table_name, rowid, ours_row, theirs_row
FROM branch_merge_preview('agent-a', 'main');

-- Structural diff between two refs
SELECT kind, table_name, rowid, new_row
FROM branch_diff('@v1', 'agent-a');
```

### 3-Way `MERGE BRANCH` Semantics

`MERGE BRANCH` returns a single summary row `(status, fast_forward, inserts, updates, deletes, ddl_ops, conflicts)` where `status` is `'up_to_date'`, `'fast_forward'` (zero-copy promote when `ours` has no changes since the merge base), or `'merged'`:

- **Pinned merge base:** Every branch records its immutable merge-base root (`base_uid` in `LMRG` v2 on object storage, or pinned CoW `DbRoot` locally). After a 3-way merge, `src`'s merge base advances to `src.head` (Git LCA semantics) so subsequent merges from `src` preserve target-only rows.
- **Convergent edits:** Identical deletions, identical row bytes, or identical DDL on both branches resolve cleanly with zero conflicts.
- **Conflict detection & policies:** Detects row-vs-row conflicts, schema conflicts, and drop-table vs modify-row conflicts:
  - `ON CONFLICT ABORT` *(default)*: returns `SQLITE_CONSTRAINT` before modifying the target.
  - `ON CONFLICT OURS`: keeps target's conflicting rows/schema and applies all non-conflicting changes.
  - `ON CONFLICT THEIRS`: overwrites target's conflicting rows/schema with source's values.
  - Cross-branch `UNIQUE` collisions on distinct rowids abort and atomically roll back the merge (`SQLITE_CONSTRAINT_UNIQUE`).
- **Atomic execution & index sync:** Executes in one `BEGIN IMMEDIATE ... COMMIT` transaction, synchronizing all secondary B-tree, `UNIQUE`, FTS/WAND, `vec_flat`, and `vec_ivf` indexes.

---

## Object-storage layout

Because copy-on-write B+Tree segments (`seg/<16-hex-id>.cow`) are immutable, creating a branch or snapshot copies **zero data pages** — it writes only a 4 KiB manifest and updates the branch registry via ETag CAS:

| Key | Purpose |
| :-- | :-- |
| `<prefix>/meta/head` | Implicit `"main"` branch (`head-uid = 0`); 100% backwards compatible with unbranched databases |
| `<prefix>/meta/heads/<16-hex-uid>` | 4 KiB CRC32-verified manifest for a named persistent branch |
| `<prefix>/meta/snaps/<16-hex-uid>` | Immutable 4 KiB CRC32-verified manifest for a named snapshot or pinned merge base |
| `<prefix>/meta/registry` | CRC32-verified registry (`"LMRG"` version 2, backwards-compatible with v1) mapping branch & snapshot names to UIDs, `base_uid`, `expires_at_ms`, and timestamped retired-segment / retired-head GC queues |
| `<prefix>/seg/<16-hex-id>.cow` | Shared immutable CoW segments written with create-only `If-None-Match: *` so concurrent branches never collide on segment IDs |

Branch and snapshot names are up to 128 bytes and validated against a strict safe character set; `"main"` is reserved and cannot be deleted.

---

## Opening a branch or snapshot

Target a branch or snapshot via URI query parameters, the CLI, or `db_engine_open_object_ex`:

```sh
# URI query parameter (works in sqlite3_open, db_engine_open, CLI, and daemon)
./bin/sqlite-mvcc "s3://my-bucket/app/prod?branch=feat-billing" "SELECT count(*) FROM invoices;"
./bin/sqlite-mvcc "s3://my-bucket/app/prod?snapshot=pre-migration" "SELECT count(*) FROM invoices;"

# CLI flags (automatically opens snapshots read-only)
./bin/sqlite-mvcc --branch feat-billing "s3://my-bucket/app/prod"
./bin/sqlite-mvcc --snapshot pre-migration "s3://my-bucket/app/prod"
```

```c
db_engine *eng = NULL;
db_engine_open_object_ex(
    "app/prod", ops, ops_ctx, /*take_ownership=*/0,
    "/tmp/mvcc-cache", 256, 16,
    DB_REF_BRANCH, "feat-billing",    /* or DB_REF_SNAPSHOT, "pre-migration" */
    SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE,
    &eng
);
```

Opening a `DB_REF_SNAPSHOT` automatically enforces `SQLITE_OPEN_READONLY`. All branches under the same database prefix share the Tier-2 local disk cache (`cache_dir`) safely because segment IDs are immutable.

---

## C API, CLI dot-commands & `PRAGMA`s

### C API ([`include/mvcc_sqlite.h`](../../include/mvcc_sqlite.h))

| Function | Behavior |
| :-- | :-- |
| `db_engine_branch_create(eng, new_name, src_ref_kind, src_name)` | Creates a persistent branch from a branch (`DB_REF_BRANCH`), snapshot (`DB_REF_SNAPSHOT`), or the engine's current ref when `src_name == NULL`. Copies zero data pages. |
| `db_engine_branch_delete(eng, name)` | Removes `name` from the registry (cannot delete `"main"`) and queues its head and segments for grace-TTL sweep. |
| `db_engine_branch_list(eng, cb, user_data)` | Streams `db_branch_info` (`name`, `parent`, `parent_is_snapshot`, `fork_txid`, `created_at_ms`), always listing `"main"` first. |
| `db_engine_branch_reset(eng, target, src_ref_kind, src_name)` | Resets `target` (`NULL` or `"main"` for main) to `(src_ref_kind, src_name)`. Monotonically bumps `txid` and schema epochs so remote readers and SSI writers sync safely without copying data pages. |
| `db_engine_branch_promote(eng, src, target, flags)` | Promotes `src` onto `target` (`NULL` or `"main"` for main). `DB_PROMOTE_FAST_FORWARD` (`0`) returns `DB_CONFLICT` if `target` diverged since `src` forked; `DB_PROMOTE_FORCE` (`1`) overwrites via CAS. |
| `db_engine_snapshot_create(eng, snap_name, src_branch)` | Creates an immutable named snapshot from `src_branch` (`NULL` = current branch). |
| `db_engine_snapshot_delete(eng, snap_name)` | Removes `snap_name` and queues its head and segments for grace-TTL sweep. |
| `db_engine_snapshot_list(eng, cb, user_data)` | Streams `db_snapshot_info` (`name`, `source_branch`, `txid`, `created_at_ms`). |

### CLI Dot-Commands & `PRAGMA`s

In [`sqlite-mvcc`](../../sqlite/cli.c) (prefix snapshot names with `@`):

```text
.branches
.branch create <name> [from|@snap]
.branch delete <name>
.branch reset <target> <src|@snap>
.branch promote <src> [target] [--force]

.snapshots
.snapshot create <name> [branch]
.snapshot delete <name>

.diff <ref_a|@snap_a> <ref_b|@snap_b>
.sweep [grace_ms]
```

From SQL, `PRAGMA branches;`, `PRAGMA snapshots;`, and `PRAGMA branch_sweep([grace_ms]);` (reaps expired TTL branches and runs two-phase GC sweep, returning `(branches_scanned, snapshots_scanned, live_segs, segs_deleted, heads_deleted)`) work alongside the SQL TVFs.

The remote daemon also exposes branch, snapshot, diff, and sweep endpoints over HTTP (`/v1/dbs/{db}/branches`, `/snapshots`, `/diff`, `/sweep`); see [Remote Daemon](daemon.md#branching-snapshots-diff--ops-plane).

---

## O(changed-pages) structural diff (C API)

`db_engine_diff` compares any two refs (branch-to-branch, snapshot-to-branch, or snapshot-to-snapshot) by walking their copy-on-write B+Trees side-by-side and **pruning identical `(pid, txid)` subtrees in O(1) with zero object-store GETs**:

```c
db_diff_stats stats;
int rc = db_engine_diff(
    eng,
    DB_REF_BRANCH, "main",
    DB_REF_BRANCH, "feat-billing",
    DB_DIFF_DEFAULT,            /* or DB_DIFF_INCLUDE_ADD_DROP_ROWS */
    on_diff_entry, user_data,   /* may be NULL to collect stats only */
    &stats
);
```

- **Entry kinds (`db_diff_entry.kind`):** `DB_DIFF_TABLE_ADD`, `DB_DIFF_TABLE_DROP`, `DB_DIFF_TABLE_SCHEMA`, `DB_DIFF_INDEX_ADD`, `DB_DIFF_INDEX_DROP`, `DB_DIFF_ROW_INSERT`, `DB_DIFF_ROW_DELETE`, `DB_DIFF_ROW_UPDATE`.
- Each entry provides `table_id`, `rowid`, `name`, and `(old_bytes, old_len)` / `(new_bytes, new_len)` carrying SQLite record or schema SQL bytes.
- By default (`DB_DIFF_DEFAULT`), adding or dropping an entire table emits `DB_DIFF_TABLE_ADD` / `DB_DIFF_TABLE_DROP`; pass `DB_DIFF_INCLUDE_ADD_DROP_ROWS` to emit per-row entries too.
- `db_diff_stats` reports `entry_count`, `subtrees_pruned`, and `pages_loaded`.

---

## Branch-safe two-phase GC sweep

Deleting a branch/snapshot or overwriting pages via commits/reset/promote never deletes shared segments immediately. Instead, superseded segment IDs and retired heads are recorded with timestamps in `meta/registry`.

An object-storage database with no branches or snapshots normally has no registry, and `VACUUM` deletes superseded segments directly once this engine has no open snapshots. If engines on other nodes may hold snapshots, set `DB_OBJ_STORE_HAS_REMOTE_READERS` in `db_object_store_ops.flags` (the Raft tier does): `VACUUM` then always retires segments to the registry, and later `VACUUM`s sweep the ones past the grace period.

```c
db_sweep_stats stats;
/* grace_ttl_ms < 0 uses the registry default (15 min = 900,000 ms).
 * Pass >= 0 to override (0 sweeps immediately when no concurrent branch creates / readers exist). */
int rc = db_engine_sweep_objects(eng, /*grace_ttl_ms=*/-1, &stats);
```

A sweep (`db_engine_sweep_objects`, `sqlite3_mvcc_sweep_objects`, or `PRAGMA branch_sweep([grace_ms])`):

1. Reaps expired TTL branches (`expires_at_ms`), then scans `"main"` plus every live branch, merge base, and snapshot in `meta/registry` to compute the reachable live segment set.
2. Drops any queued segment still reachable by any live ref (`segs_dropped_live`).
3. Retains unreachable segments newer than `grace_ttl_ms` (`segs_kept_grace`) to protect concurrent readers and in-flight branch creations.
4. Deletes expired unreachable segments (`segs_deleted`) and retired heads (`heads_deleted`), then atomically updates `meta/registry`.

`db_sweep_stats` reports `branches_scanned`, `snapshots_scanned`, `live_segs`, `segs_deleted`, `heads_deleted`, `segs_kept_grace`, and `segs_dropped_live`.

---

## Tests

```sh
# Object-storage branching, diff & sweep suite
make test-branching && ./build/test_branching

# SQL-native branching, AS OF time-travel, TVFs, 3-way MERGE & adversarial torture suites
make test-code-branch-sql test-code-branch-torture
./build/test_code_and_branch_sql
./build/test_code_and_branch_torture

# Sanitizer builds (ASan / TSan / UBSan)
make build/test_branching_asan build/test_branching_tsan build/test_branching_ubsan
./build/test_branching_asan
./build/test_branching_tsan
./build/test_branching_ubsan
```
