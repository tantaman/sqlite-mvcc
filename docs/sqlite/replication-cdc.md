# Logical Replication & Structured CDC

MVCC SQLite includes a **storage-agnostic logical replication and structured Change Data Capture (CDC)** engine (`db_repl_*` in [`include/mvcc_sqlite.h`](../../include/mvcc_sqlite.h#L1336-L1544)).

It works identically across **every storage backend** — local NVMe POSIX CoW files, S3/R2/`mem://` object storage, `:memory:`, and WebAssembly — allowing direct cross-storage replication (for example, NVMe primary to S3/R2 replica, or S3 primary to local NVMe read replica) as well as offline CDC consumption without SQL parsing.

## Architecture & zero-overhead capture

Replication state lives inside four hidden copy-on-write B+Trees inside `DbRoot`:

- `__mvcc_repl_meta` — 16-byte publisher `db_id` and per-source subscriber progress (`applied_lsn`)
- `__mvcc_repl_slots` — named replication slots (`snapshot_lsn`, `confirmed_lsn`, DDL flags)
- `__mvcc_repl_schemas` — versioned historical table schemas indexed by `table_epoch`
- `__mvcc_repl_log` — chunked, CRC32-verified transaction log keyed by `(lsn, chunk_idx)`

Because all four tables live inside `DbRoot`, CDC records commit **atomically with the user transaction** on every backend.

- **Zero overhead when unused:** Capture is gated by a `repl_active` flag. When zero replication slots exist, normal transactions pay zero CDC encoding or storage overhead. Creating the first slot activates capture; dropping the last slot deactivates it.
- **Clean logical stream:** Same-transaction write chains collapse cleanly; `SAVEPOINT` / `ROLLBACK TO` rollbacks are omitted; triggers and foreign-key cascades are captured once as concrete row mutations (and never re-fired on subscriber apply); `ALTER TABLE RENAME` and `VIRTUAL` generated columns emit zero spurious row-copy events.
- **Verified wire format:** Framing, chunking (16 KiB `REPL_CHUNK_MAX`), big-endian codecs, and trailing CRC32 checks are implemented in zero-unsafe, Z3-verified `#lang bedrock` ([`sqlite/repl-format.rkt`](../../sqlite/repl-format.rkt); batch magic `"LMRB"`, tx chunk magic `"LMRT"`, version `1`). Every batch prepends `REPL_REC_RELATION` descriptors for every `table_epoch` it references, so batches are **100% self-describing and offline-decodable** even after later `ALTER`/`DROP` statements or after closing the publisher.

## Replication slots & durability gating

### Identity & durability

| Function | Purpose |
|:--|:--|
| `db_repl_db_id(engine, out_db_id[16])` | Reads the publisher's 16-byte UUID (`DB_NOTFOUND` if replication has never been initialized). |
| `db_repl_durable_lsn(engine, flags)` | Returns the highest LSN safe to replicate. With `flags = 0`, returns the committed/flushed LSN (respecting S3 `flush_ms` so unflushed RAM commits are not exposed). With `DB_REPL_READ_STRICT_SYNCED`, gates strictly on the `fsync` barrier on local disk (`NORMAL` mode). |

### Slot lifecycle

| Function | Purpose |
|:--|:--|
| `db_repl_slot_create(engine, name, opts, out_info)` | Creates a named slot (returns `DB_CONSTRAINT` if it already exists), initializes `__mvcc_repl_*` if needed, activates capture, and records `snapshot_lsn`. `opts == NULL` or `opts->flags == 0` defaults to `DB_REPL_SLOT_INCLUDE_ALL_DDL`. |
| `db_repl_slot_get(engine, name, out_info)` | Reads `db_repl_slot_info` (`db_id`, `snapshot_lsn`, `confirmed_lsn`, `flags`). |
| `db_repl_slot_advance(engine, name, confirmed_lsn)` | Advances a slot's `confirmed_lsn` watermark once downstream consumers have durably processed through that LSN. |
| `db_repl_prune(engine, &deleted_entries)` | Deletes log chunks at or below the minimum `confirmed_lsn` across all active slots (returns count of deleted entries). |
| `db_repl_slot_drop(engine, name)` | Drops a slot and disables capture when the last slot is removed. |

Slot option flags (`db_repl_slot_opts.flags`):

- `DB_REPL_SLOT_INCLUDE_INDEXES` (`0x0001`)
- `DB_REPL_SLOT_INCLUDE_VIEWS` (`0x0002`)
- `DB_REPL_SLOT_INCLUDE_TRIGGERS` (`0x0004`)
- `DB_REPL_SLOT_INCLUDE_ALL_DDL` (`0x0007`)

## Snapshot backfill & incremental reads

A new subscriber bootstraps with a wait-free MVCC snapshot and transitions seamlessly to incremental LSN streaming with zero gaps or duplicates:

1. **Create slot:** `db_repl_slot_create(pub, "sub1", NULL, &slot_info)`
2. **Pin & stream consistent snapshot:**
   - `db_repl_snapshot_open(pub, "sub1", &snap)` pins a wait-free MVCC snapshot (`lsn = db_repl_snapshot_lsn(snap)`). Writers continue concurrently without blocking.
   - Loop `db_repl_snapshot_next_batch(snap, max_bytes, &batch)` (`max_bytes == 0` defaults to 256 KiB). Each batch carries `DB_REPL_BATCH_SNAPSHOT`; the final batch also sets `DB_REPL_BATCH_SNAPSHOT_DONE` (and subsequent calls return `DB_OK` with `batch == NULL`).
   - Free each batch with `db_repl_batch_free(batch)` and close with `db_repl_snapshot_close(snap)`.
3. **Stream incremental changes:**
   - Start with `cursor_lsn = snap_lsn` and call `db_repl_read(pub, cursor_lsn, &read_opts, &batch)` (`max_bytes == 0` defaults to 1 MiB; pass `DB_REPL_READ_STRICT_SYNCED` in `read_opts.flags` to wait for `fsync` barriers).
   - When no new durable transactions exist after `cursor_lsn`, `db_repl_read` returns `DB_OK` with `batch == NULL`.
   - Inspect batches with `db_repl_batch_data(batch, &len)`, `db_repl_batch_first_lsn`, `db_repl_batch_last_lsn`, `db_repl_batch_flags`, and `db_repl_batch_has_more`.
   - Advance `cursor_lsn = db_repl_batch_last_lsn(batch)`, periodically call `db_repl_slot_advance(pub, "sub1", cursor_lsn)`, and run `db_repl_prune(pub, NULL)` to reclaim old log chunks.

## Offline structured CDC decoder (`db_repl_decode`)

`db_repl_decode(data, len, &cbs, user_data)` requires **no open `db_engine`** — it can run in a separate process, worker, or consumer service over serialized batch bytes stored on disk, Kafka, or S3.

```c
db_repl_callbacks cbs = {
    .on_begin    = my_on_begin,     /* (ud, db_id[16], lsn, origin_id, flags) */
    .on_ddl      = my_on_ddl,       /* (ud, const db_repl_ddl_event *ev) */
    .on_row      = my_on_row,       /* (ud, const db_repl_row_event *ev) */
    .on_truncate = my_on_truncate,  /* (ud, const db_repl_table_schema *schema) */
    .on_commit   = my_on_commit,    /* (ud, lsn) */
};
int rc = db_repl_decode(bytes, len, &cbs, user_data);
```

Returning any non-zero value from a callback aborts decoding immediately (returning `DB_ABORT` or the callback's error code). Malformed or CRC-corrupted batches fail with `DB_CORRUPT`.

### Typed DDL events (no SQL parsing required)

Every DDL event delivers a fully parsed `db_repl_ddl_event` (alongside the original `sql` string for reference) covering all 15 DDL kinds:

- Tables: `DB_REPL_DDL_CREATE_TABLE`, `DB_REPL_DDL_DROP_TABLE`, `DB_REPL_DDL_ALTER_ADD_COLUMN`, `DB_REPL_DDL_ALTER_RENAME_COLUMN`, `DB_REPL_DDL_ALTER_RENAME_TABLE`, `DB_REPL_DDL_ALTER_TABLE` (generalized `ALTER TABLE` clauses: drop/alter column, defaults, constraints, `STRICT`)
- Types (`ENUM`): `DB_REPL_DDL_CREATE_TYPE`, `DB_REPL_DDL_DROP_TYPE`, `DB_REPL_DDL_ALTER_TYPE`
- Indexes: `DB_REPL_DDL_CREATE_INDEX`, `DB_REPL_DDL_DROP_INDEX` (with typed `db_repl_index_col[]` entries: `col_name`, `col_idx`, `desc`, `collation`, `is_unique`)
- Views & triggers: `DB_REPL_DDL_CREATE_VIEW` (with `select_sql`), `DB_REPL_DDL_DROP_VIEW`, `DB_REPL_DDL_CREATE_TRIGGER` (with `timing`, `event`), `DB_REPL_DDL_DROP_TRIGGER`

Table schemas (`db_repl_table_schema`) expose `table_id`, `table_epoch`, `table_name`, `without_rowid`, `is_strict`, `int_pk_col`, and an array of `db_repl_col_def` entries (`name`, `declared_type`, `affinity`, `collation`, `not_null`, `is_pk`, `is_int_pk`, `autoincrement`, `is_unique`, `pk_ordinal`, `gen_kind`, `has_default`, `default_sql`, and pre-decoded constant `default_val`).

### Row events & primary-key semantics

Each `db_repl_row_event` delivers:

- `op`: `DB_REPL_OP_INSERT` (`1`), `DB_REPL_OP_UPDATE` (`2`), or `DB_REPL_OP_DELETE` (`3`)
- `rowid` and `schema` (pinned to the exact historical `table_epoch` of that transaction)
- `cols[0..ncols-1]`: typed `db_repl_val` after-image (`SQLITE_INTEGER`, `SQLITE_FLOAT`, `SQLITE_TEXT` NUL-terminated, `SQLITE_BLOB` raw bytes with exact `len`, `SQLITE_NULL`, plus `uint8_t subtype` carrying `DB_SUBTYPE_*` for rich types; `ncols == 0` on `DELETE`; `ALTER ADD COLUMN DEFAULT` values are materialized automatically)
- `old_pk[0..n_old_pk-1]`: populated **only** on `DELETE` or primary-key-changing `UPDATE` of non-`INTEGER PRIMARY KEY` or `WITHOUT ROWID` tables (0-byte overhead on `INTEGER PRIMARY KEY` tables and non-PK updates)

## Atomic idempotent applier (`db_repl_apply`)

Replicate directly into another MVCC SQLite database — regardless of whether primary and subscriber use local NVMe, S3/R2, `mem://`, or `:memory:`:

```c
uint64_t applied_lsn = 0;
int rc = db_repl_apply(sub_engine, batch_bytes, batch_len, /*opts=*/NULL, &applied_lsn);
```

- **Transactional & idempotent:** Each replicated transaction commits atomically alongside its progress marker `(source_db_id -> lsn)` inside the subscriber's `__mvcc_repl_meta`. Re-delivering a batch with `lsn <= applied_lsn` is safely skipped (`db_repl_applied_lsn(sub_engine, source_db_id, &lsn)` queries current progress). For multi-batch snapshots, progress is recorded when `DB_REPL_BATCH_SNAPSHOT_DONE` commits.
- **Subscriber-only indexes:** Subscribers may maintain extra secondary indexes not present on the publisher; `db_repl_apply` updates all subscriber indexes for each row mutation automatically.
- **No double triggers / cascades:** Captured trigger and foreign-key side effects are applied directly as row operations without re-firing subscriber triggers.
- **Options (`db_repl_apply_opts`):**
  - `DB_REPL_APPLY_SKIP_DDL` (`0x0001`): apply row changes only (for schema-managed replicas).
  - `DB_REPL_APPLY_ALLOW_CASCADE` (`0x0002`): re-emit applied transactions into the subscriber's own replication log (suppressed by default to prevent replication loops), optionally tagging transactions with `opts.origin_id`.

## End-to-end example

```c
/* 1. Publisher: create slot and pin consistent snapshot */
db_repl_slot_info slot;
db_repl_slot_create(pub, "replica_1", NULL, &slot);

db_repl_snapshot *snap = NULL;
db_repl_snapshot_open(pub, "replica_1", &snap);
uint64_t cursor = db_repl_snapshot_lsn(snap);

for (;;) {
    db_repl_batch *b = NULL;
    db_repl_snapshot_next_batch(snap, 0, &b);
    if (!b) break;
    uint64_t len = 0;
    const uint8_t *bytes = db_repl_batch_data(b, &len);
    db_repl_apply(sub, bytes, len, NULL, NULL);
    db_repl_batch_free(b);
}
db_repl_snapshot_close(snap);
db_repl_slot_advance(pub, "replica_1", cursor);

/* 2. Incremental catch-up loop (poll or trigger on commit_notify) */
db_repl_read_opts ropts = { .flags = 0, .max_bytes = 1024 * 1024 };
for (;;) {
    db_repl_batch *b = NULL;
    db_repl_read(pub, cursor, &ropts, &b);
    if (!b) break;
    uint64_t len = 0;
    const uint8_t *bytes = db_repl_batch_data(b, &len);
    db_repl_apply(sub, bytes, len, NULL, &cursor);
    int more = db_repl_batch_has_more(b);
    db_repl_batch_free(b);
    db_repl_slot_advance(pub, "replica_1", cursor);
    if (!more) break;
}
db_repl_prune(pub, NULL);
```

## Tests

```sh
make test-replication && ./build/test_replication

# Sanitizer builds (ASan / TSan / UBSan)
make build/test_replication_asan build/test_replication_tsan build/test_replication_ubsan
./build/test_replication_asan
./build/test_replication_tsan
./build/test_replication_ubsan
```

The suite in [`tests/test_replication.c`](../../tests/test_replication.c) (alongside `tests/test_alter_and_types.c`) tests `:memory:`, local NVMe CoW persistence, object storage (`mem://` Tier-1 inline deltas, Tier-3 `flush_ms` gating, multi-node CAS), offline decoding, all 15 DDL kinds & rich-type subtypes, `WITHOUT ROWID` / composite PKs, snapshot pagination + concurrent writes, cross-storage `db_repl_apply` with cascading + subscriber-only indexes, randomized DML+DDL differential parity, and multi-threaded TSan stress.
