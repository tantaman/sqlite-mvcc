# Bugs: Correlated EXISTS residual caching & WITHOUT ROWID `IN (...)` filter dropping rows

Fix two wrong-answer bugs in the Bedrock SQLite query planner/executor:

### 1. Correlated `EXISTS` with an indexed term + residual outer-column comparison
When an `EXISTS` / `NOT EXISTS` subquery has an indexed predicate plus a single residual comparison against an outer column — for example:
```sql
CREATE TABLE eo(id INTEGER PRIMARY KEY, n INTEGER);
CREATE TABLE ei(fk INTEGER, tag TEXT, n INTEGER);
CREATE INDEX ei_tag ON ei(tag);
INSERT INTO eo VALUES(1,1),(2,2),(3,3),(4,4);
INSERT INTO ei VALUES(2,'2',20),(4,'2',40),(1,'9',10);

SELECT group_concat(id,'|')
FROM (SELECT id FROM eo WHERE EXISTS (SELECT 1 FROM ei WHERE ei.fk = eo.id AND ei.tag = '2') ORDER BY id);
-- Expected: 2|4
```
the compiled fast-int residual check treats the outer column (`eo.id`) as a constant and caches the first outer row's value across the whole scan, returning wrong rows for subsequent outer rows (while bound parameters like `?1` should still work correctly across re-binds).

### 2. `WITHOUT ROWID` and `UNIQUE`-index `IN (...)` / `OR` combined with another predicate
On a `WITHOUT ROWID` table (or via a `UNIQUE` index) when a query combines an `IN (...)` (or equivalent `OR` list) with another predicate (e.g. `WHERE k IN (1, 3) AND n > 0`, `WHERE u IN (10, 30, 40) AND n IS NOT NULL`, or `WHERE (k = 1 OR k = 4) AND n > 0`), matching rows are dropped because the filter re-checks or mis-binds columns against the `WITHOUT ROWID` table schema.

Fix both bugs in Bedrock and verify with `./bin/lang-maker check sqlite/core_bridge.rkt` and `make test-read-paths && ./build/test_read_paths`. Do not modify files under `tests/`.
