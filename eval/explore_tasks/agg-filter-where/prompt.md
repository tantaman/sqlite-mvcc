# Feature: Support SQL `FILTER (WHERE ...)` on aggregates

Add support for the standard SQL `FILTER (WHERE <cond>)` clause on aggregate functions and aggregate window functions (matching SQLite).

### Requirements
1. **Syntax & Parsing**
   - Parse `fn(...) FILTER (WHERE <expr>)` (case-insensitive `FILTER` and `WHERE`), both standalone and before `OVER (...)`.
   - `FILTER` must remain usable as an ordinary identifier/alias everywhere else (e.g. `SELECT n AS filter FROM t WHERE filter > 2`, `SELECT max(n) filter FROM t`).
   - Missing `WHERE` (e.g. `count(*) FILTER (n > 1)`) is a syntax error.
2. **Validation & Resolution**
   - `FILTER` on a non-aggregate (scalar function like `abs(n)`, multi-arg scalar `max(n, 2)`, non-aggregate window function like `row_number()`, or application-defined scalar function) must return an error.
   - Aggregate calls inside a `FILTER (WHERE ...)` clause (e.g. `count(*) FILTER (WHERE count(*) > 1)`) and unresolved column names inside `FILTER` must error.
   - The `FILTER` expression participates in column resolution, subquery/EXISTS handling, and determining which outer/inner query owns a correlated aggregate.
3. **Execution & Planning**
   - Works for builtin aggregates (`count(*)`, `count(DISTINCT ...)`, `sum`, `min`, `max`, `array_agg`, `group_concat`, etc.), application-defined aggregates (`sqlite3_create_function`), `GROUP BY` / `HAVING` / `ORDER BY`, joins, and aggregate window functions (`OVER (...)`).
   - Two calls to the same aggregate with *different* `FILTER` predicates must not be merged/deduplicated into one accumulator.
   - Fast paths that cannot apply a per-aggregate `FILTER` condition must decline such queries so execution falls back cleanly.
   - `NULL` or false filter conditions skip the row (`count(*) FILTER (WHERE NULL)` returns `0`; `sum(n) FILTER (WHERE ...)` with no passing rows returns `NULL`).

Implement this across the Bedrock SQLite packages and verify with `./bin/lang-maker check sqlite/core_bridge.rkt` and `make test-read-paths && ./build/test_read_paths`. Do not modify files under `tests/`.
