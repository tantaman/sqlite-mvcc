# Bug: Unbounded RANGE window frame side drops NULL / TEXT / BLOB keys

In SQL window functions using a `RANGE BETWEEN` frame where one side is `UNBOUNDED PRECEDING` or `UNBOUNDED FOLLOWING` and the other side is a numeric offset (e.g. `1 PRECEDING` or `1 FOLLOWING`), rows with `NULL`, `TEXT`, or `BLOB` `ORDER BY` keys are mishandled:

- An `UNBOUNDED PRECEDING` or `UNBOUNDED FOLLOWING` bound stops at the first/last numeric key instead of spanning to the start/end of the partition, dropping `NULL`, `TEXT`, and `BLOB` rows from numeric rows' frames.
- A row whose own `ORDER BY` key is `NULL`, `TEXT`, or `BLOB` only sees its peers even when one side of the frame is unbounded.

### Expected behavior (matching SQLite)
- An unbounded side (`UNBOUNDED PRECEDING` / `UNBOUNDED FOLLOWING`) always includes every row to that edge of the partition, including `NULL`, `TEXT`, and `BLOB` keys (and respecting `ASC` / `DESC` / `NULLS FIRST` / `NULLS LAST`).
- A numeric offset bound (`N PRECEDING` / `N FOLLOWING`) still reaches only numeric keys, and from a non-numeric key reaches only that row's peer group.

### Example
```sql
WITH t(i,k,v) AS (VALUES(1,NULL,1),(2,1,10),(3,2,100),(4,4,1000),(5,'x',10000),(6,NULL,100000))
SELECT sum(v) OVER (ORDER BY k RANGE BETWEEN UNBOUNDED PRECEDING AND 1 FOLLOWING) FROM t ORDER BY i;
-- Expected: 100001, 100111, 100111, 101111, 111111, 100001
```

Fix this in the Bedrock SQLite engine and verify with `./bin/lang-maker check sqlite/core_bridge.rkt` and `make test-production && ./build/test_production` (or a small repro against `build/sqlite-mvcc`). Do not modify files under `tests/`.
