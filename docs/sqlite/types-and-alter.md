# Rich Data Types & Extended `ALTER TABLE`

MVCC SQLite extends SQLite with **full transactional `ALTER TABLE`** and **first-class rich types** — `BOOLEAN`, `UUID`, `JSON`, binary `JSONB`, `ENUM`, and typed `ARRAY` (`T[]`) — stored natively in Format 5 records without breaking existing databases.

Rich types preserve their exact subtypes across cold reopen, `VACUUM`, `sqlite3_backup`, `ATTACH`/`TEMP`, `UPSERT`/`RETURNING`, triggers (`OLD`/`NEW`), views, zero-copy branching & 3-way merge, logical replication (`db_repl_*`), and [`sqlite-mvccd`](daemon.md) HTTP JSON.

---

## 1. Extended `ALTER TABLE`

Every `ALTER TABLE` variant is **transactional, savepoint-safe, MVCC snapshot-isolated, SSI conflict-checked, and replicated via `DB_REPL_DDL_ALTER_TABLE` (code `12`)**:

```sql
-- Add, drop, and rename columns or tables
ALTER TABLE [schema.]tbl ADD [COLUMN] <col_def>;
ALTER TABLE [schema.]tbl DROP [COLUMN] [IF EXISTS] <col> [RESTRICT | CASCADE];
ALTER TABLE [schema.]tbl RENAME TO <new_name>;
ALTER TABLE [schema.]tbl RENAME [COLUMN] <old_col> TO <new_col>;

-- Change column types (with optional multi-column USING conversion expression)
ALTER TABLE [schema.]tbl ALTER [COLUMN] <col> [SET DATA] TYPE <new_type> [USING <expr>];

-- Defaults and NOT NULL constraints
ALTER TABLE [schema.]tbl ALTER [COLUMN] <col> SET DEFAULT <expr>;
ALTER TABLE [schema.]tbl ALTER [COLUMN] <col> DROP DEFAULT;
ALTER TABLE [schema.]tbl ALTER [COLUMN] <col> SET NOT NULL;
ALTER TABLE [schema.]tbl ALTER [COLUMN] <col> DROP NOT NULL;

-- Table constraints & primary keys
ALTER TABLE [schema.]tbl ADD [CONSTRAINT <name>] (
  CHECK(...) | UNIQUE(...) | FOREIGN KEY(...) REFERENCES ... | PRIMARY KEY(...)
);
ALTER TABLE [schema.]tbl DROP CONSTRAINT [IF EXISTS] <name> [RESTRICT | CASCADE];
ALTER TABLE [schema.]tbl DROP PRIMARY KEY [RESTRICT | CASCADE];

-- Toggle STRICT mode
ALTER TABLE [schema.]tbl SET STRICT;
ALTER TABLE [schema.]tbl DROP STRICT;
```

### Key Rules

- **`DROP COLUMN`:** Rejects dropping a primary key column, the sole remaining column, or columns referenced by generated columns, table `CHECK`s, `FOREIGN KEY`s, or indexes — unless `CASCADE` is specified (which drops dependent indexes, including FTS and vector indexes).
- **`RENAME COLUMN`:** Rewrites referencing `USING fts(...)` and `USING vec_*` index definitions automatically.
- **`ALTER COLUMN ... TYPE ... [USING expr]`:** Recomputes generated columns, validates `CHECK`/`UNIQUE`/`STRICT` constraints, rebuilds affected indexes, supports overlapping `INTEGER PRIMARY KEY` shifts (e.g. `USING id + 1`), and rolls back atomically on any constraint failure.
- **`SET NOT NULL` / `SET STRICT`:** Validates all existing rows before committing (`SQLITE_CONSTRAINT_NOTNULL` / `SQLITE_CONSTRAINT_DATATYPE` on failure).
- **`ADD PRIMARY KEY (id)`** on an `INTEGER` column promotes it to `INTEGER PRIMARY KEY`; **`DROP PRIMARY KEY`** materializes `INTEGER PRIMARY KEY` back into row records.

---

## 2. First-Class Rich Types

All rich types enforce type validation on both normal and `STRICT` tables (returning `SQLITE_CONSTRAINT_DATATYPE` on invalid inputs).

### `BOOLEAN` / `BOOL`

- **Literals & coercion:** `TRUE` / `FALSE` literals carry `DB_SUBTYPE_BOOL`; `NOT true` returns boolean (while `NOT 1` stays `'integer'`). Columns and `CAST(x AS BOOLEAN)` accept booleans, integers `0`/`1`, or trimmed case-insensitive strings `'true'`/`'t'`/`'yes'`/`'y'`/`'on'`/`'1'` and `'false'`/`'f'`/`'no'`/`'n'`/`'off'`/`'0'`.
- **Functions & casts:** `bool(x)`, `CAST(x AS BOOLEAN|BOOL)`, `typeof(x)` → `'boolean'`.
- **C API & JSON:** `sqlite3_column_int` returns `1`/`0`, `sqlite3_column_text` returns `"true"`/`"false"`, `json_object`/`json_array` emit JSON `true`/`false`, and B-tree indexes work normally.

### `UUID`

- **Storage:** 16-byte raw big-endian RFC 9562/4122 bytes (`sqlite3_column_blob` returns 16 bytes; `sqlite3_column_text` formats canonical lowercase 36-char hyphenated string).
- **Accepted text inputs:** Canonical 36-char (`550e8400-e29b-41d4-a716-446655440000`), bare 32-hex, braced `{...}`, and `urn:uuid:...` (case-insensitive).
- **Functions & casts:**
  - `uuidv4()`, `gen_random_uuid()` — random v4 UUID
  - `uuidv7()` — monotonic lock-free RFC 9562 time-ordered v7 UUID (48-bit Unix ms + 12-bit monotonic seq + 62-bit random; works in freestanding `wasm32` too)
  - `uuid(x)`, `CAST(x AS UUID)`, `uuid_str(u)`, `uuid_blob(u)` (16-byte plain blob), `uuid_version(u)`, `uuid_timestamp_ms(u)` (`NULL` for non-v7)
- **Indexing & joins:** First-class `PRIMARY KEY`, `FOREIGN KEY`, B-tree index, and join key; compares directly against canonical UUID text strings (`WHERE id = '550e8400-...'`).

### `JSON` & Binary `JSONB`

- **`JSON`:** Validated UTF-8 JSON text (`DB_SUBTYPE_JSON`).
- **`JSONB`:** Compact zero-unsafe v1 binary representation ([`sqlite/ext-jsonb.rkt`](../../sqlite/ext-jsonb.rkt), `DB_SUBTYPE_JSONB`, max nesting depth 256).
- **Operators & equality:** `->`, `->>`, `@>` (deep JSON containment, e.g. `payload @> '{"nested":{"x":true}}'`), and whitespace-insensitive equality against JSON text (`WHERE jb = '{ "n" : 42 }'`).
- **Functions & casts:**
  - `CAST(x AS JSON)` and `CAST(x AS JSONB)`.
  - All standard JSON1 functions (`json`, `json_valid` including `json_valid(x, 4)` for JSONB, `json_type`, `json_extract`, `json_object`, `json_array`, `json_array_length`, `json_set`, `json_insert`, `json_replace`, `json_remove`, `json_quote`, `json_patch`) accept `JSONB` inputs and embed `JSON`/`JSONB`/`BOOLEAN`/`UUID`/`ENUM`/`ARRAY` values without double-escaping.
  - `json_each(x)` as a table: one row for each element of an array or object, or for a single value, with `key`, `value`, `type`, `atom`, `id`, `parent`, `fullkey` and `path`. `WHERE id IN (SELECT value FROM json_each(?))` reads the list once. `json_each(x, path)` begins at `path` (`json_each(doc, '$.tags')`), and gives no rows if nothing is there. In a join its argument cannot name a column of the other table (`FROM t, json_each(t.doc)`); a subquery can (`(SELECT count(*) FROM json_each(t.doc))`). There is no `json_tree`.
  - Binary JSONB functions: `jsonb(x)`, `jsonb_array(...)`, `jsonb_object(...)`, `jsonb_extract(x, path...)`, `jsonb_set(...)`, `jsonb_insert(...)`, `jsonb_replace(...)`, `jsonb_remove(...)`, `jsonb_patch(a, b)`, `jsonb_contains(a, b)`, `jsonb_has_key(doc, key)`.

### `ENUM`

```sql
CREATE TYPE [IF NOT EXISTS] [schema.]ticket_status AS ENUM ('open', 'triaged', 'closed');
ALTER TYPE ticket_status ADD VALUE [IF NOT EXISTS] 'blocked' BEFORE 'closed';
ALTER TYPE ticket_status RENAME VALUE 'triaged' TO 'in_progress';
DROP TYPE [IF EXISTS] ticket_status [RESTRICT | CASCADE];
```

- **Declaration-ordinal ordering:** Comparisons (`<`, `<=`, `>`, `>=`, `BETWEEN`, `ORDER BY`, `MIN`/`MAX`) and secondary B-tree indexes sort strictly by **declaration ordinal**, not alphabetically.
- **Transactional schema evolution:** `ALTER TYPE ... ADD VALUE ... BEFORE` shifts ordinals and atomically rebuilds dependent indexes; `RENAME VALUE` rewrites stored rows (including `enum[]` elements) and column defaults. `DROP TYPE` defaults to `RESTRICT` (rejects if referenced); `CASCADE` converts referencing `enum` columns to `TEXT` and `enum[]` columns to `TEXT[]` preserving labels. Replicated via `DB_REPL_DDL_CREATE_TYPE` (`13`), `DROP_TYPE` (`14`), and `ALTER_TYPE` (`15`).
- **Functions & casts:** `enum_ordinal(val)` (0-based integer), `enum_type(val)` (type name), `enum_range('ticket_status')` (JSON array of labels), `CAST('open' AS ticket_status)`.

### `ARRAY` (`T[]`, Nested `T[][]`, Untyped `ARRAY`)

```sql
CREATE TABLE posts (
  id INTEGER PRIMARY KEY,
  tags TEXT[] NOT NULL DEFAULT ARRAY['general'],
  scores INT[],
  matrix INT[][]
);

INSERT INTO posts VALUES (1, ARRAY['mvcc', 'sqlite'], '[10, 20, 30]', ARRAY[ARRAY[1,2], ARRAY[3,4]]);

SELECT p.id, p.tags[1], u.tag
FROM posts p, unnest(p.tags) AS u(tag)
WHERE p.tags @> ARRAY['mvcc'] AND 20 = ANY(p.scores);
```

- **Column declarations:** `INT[]`, `TEXT[]`, `REAL[]`, `BLOB[]`, `BOOLEAN[]`, `UUID[]`, `JSON[]`, `JSONB[]`, `<enum_type>[]`, nested `T[][]`, or untyped `ARRAY`. Accepts `ARRAY[...]` literals or JSON array strings (`'[1, 2]'`), validating every element's type and preserving per-element subtypes.
- **1-based subscripting:** `expr[i]` and chained `expr[i][j]` (out-of-bounds `[0]` or `[n+1]` returns `NULL`). Subscripting requires **no whitespace before `[`** so SQLite bracket-quoted identifiers (`[my table]`) and implicit bracket aliases (`SELECT [col 1] [my alias]`) remain unaffected.
- **Operators:**
  - `||` — array-array concat, array-scalar append, scalar-array prepend
  - `@>` — array contains (`ARRAY[1,2,3] @> ARRAY[3,1]` → `true`; `NULL` does not match `NULL`)
  - `&&` — array overlap (`ARRAY[1,2] && ARRAY[2,3]` → `true`)
  - `<op> ANY(arr)` / `<op> SOME(arr)` / `<op> ALL(arr)` with full SQL 3-valued `NULL` logic
  - Lexicographical element-wise `=`, `<`, `GROUP BY`, `DISTINCT`, `ORDER BY`, `INNER JOIN`
- **Functions, aggregates & TVF:**
  - `array_length(arr [, dim])`, `cardinality(arr)`
  - `array_append(arr, elem)`, `array_prepend(elem, arr)`, `array_cat(a, b)`
  - `array_position(arr, elem)` (1-based, matches `NULL`)
  - `array_contains(a, b)`, `array_overlap(a, b)`
  - `array_remove(arr, elem)`, `array_distinct(arr)`, `array_slice(arr, lo, hi)` (1-based inclusive)
  - `array_to_string(arr, delim [, null_str])`, `string_to_array(str, delim [, null_str])`
  - `array_agg([DISTINCT] expr)` (supports `GROUP BY`, window `OVER (...)`, CTEs, correlated subqueries; returns `NULL` on empty input)
  - `unnest(array_expr)` table-valued function (standalone `FROM unnest(...) AS u(x)`, lateral comma join, `LEFT JOIN unnest(...) ON 1=1`, and nested multi-level lateral unnest)

---

## 3. Format 5 Record Encoding, C API & Daemon Wire Mapping

Rich types encode cleanly inside Format 5 records using SQLite's reserved serial types `10` and `11` ([`sqlite/format.rkt`](../../sqlite/format.rkt)):

| Rich Type | Record Encoding | C API Base Type | `DB_SUBTYPE_*` | `typeof(x)` | `sqlite-mvccd` JSON Type |
| :-- | :-- | :-- | :-- | :-- | :-- |
| `BOOLEAN` | `st=10` (`false`), `st=11, ext=0` (`true`) | `SQLITE_INTEGER` | `DB_SUBTYPE_BOOL` (`'B'`) | `'boolean'` | `{"type":"boolean","value":true}` |
| `UUID` | `st=11, ext=1` + 16B BE | `SQLITE_BLOB` (16B) | `DB_SUBTYPE_UUID` (`'U'`) | `'uuid'` | `{"type":"uuid","value":"550e8400-..."}` |
| `JSON` | `st=11, ext=8+(len<<2)+0` + UTF-8 | `SQLITE_TEXT` | `DB_SUBTYPE_JSON` (`'J'`) | `'json'` | `{"type":"json","value":{...}}` |
| `JSONB` | `st=11, ext=8+(len<<2)+1` + v1 binary | `SQLITE_BLOB` | `DB_SUBTYPE_JSONB` (`'b'`) | `'jsonb'` | `{"type":"json","value":{...}}` |
| `ARRAY` | `st=11, ext=8+(len<<2)+2` + v1 binary | `SQLITE_BLOB` | `DB_SUBTYPE_ARRAY` (`'A'`) | `'array'` | `{"type":"array","value":[...]}` |
| `ENUM` | `st=11, ext=8+((len+8)<<2)+3` + `(tid\|ord)` + label | `SQLITE_TEXT` | `DB_SUBTYPE_ENUM` (`'E'`) | `'enum'` | `{"type":"text","value":"open"}` |

### C API Helpers ([`include/mvcc_sqlite.h`](../../include/mvcc_sqlite.h))

- **`sqlite3_*`:** `sqlite3_bind_bool`, `sqlite3_bind_uuid`, `sqlite3_bind_json`, `sqlite3_bind_array_json`, `sqlite3_column_subtype`, `sqlite3_value_subtype`, `sqlite3_result_subtype`.
- **`db_*`:** `db_bind_bool`, `db_bind_uuid`, `db_bind_json`, `db_bind_array_json`, `db_column_subtype`, `db_column_bool`, `db_column_uuid`, plus `DB_SUBTYPE_{NONE,BOOL,UUID,JSON,JSONB,ENUM,ARRAY}`.
- **Logical replication:** `db_repl_val.subtype` carries `DB_SUBTYPE_*` on every decoded row column.

---

## 4. Tests

```sh
make test-alter-types && ./build/test_alter_and_types

# Sanitizer builds (ASan / TSan / UBSan)
make build/test_alter_and_types_asan build/test_alter_and_types_tsan build/test_alter_and_types_ubsan
./build/test_alter_and_types_asan
./build/test_alter_and_types_tsan
./build/test_alter_and_types_ubsan
```
