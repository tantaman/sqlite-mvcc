# External SQL, SQLite Compatibility, Metamorphic & SSI Isolation Suites

Harnesses for importing and running external SQL / SQLite / MVCC-SSI test suites against `sqlite-mvcc` (`build/libsqlite_mvcc.a`), with differential verification against stock SQLite (`SQLITE_PREFIX=...`).

Upstream corpora are fetched into `.gitignore`d `benchmarks/upstream/`:

```sh
make sql-suites-fetch
```

## Suites & Targets

| Make Target | What It Tests | Baseline (`sqlite-mvcc` vs SQLite 3.54.1) |
| :-- | :-- | :-- |
| `make test-isolation-ssi-run` | Full **Hermitage** (G0, G1a/b/c, OTV, PMP, P4, G-single, G2-item, G2 phantoms, 3-txn ring) + **PostgreSQL SSI specs** (`read-only-anomaly` × 4, `receipt-report`, `project-manager`, `classroom-scheduling`, `total-scratchpad`, `partial-seqscan`, `fk-contention`, `multiple-row-versions`, `aborted-keyrevoke`) + liveness checks on both local file & `mem://` object storage | **60/60 pass** (clean under ASan+UBSan) |
| `make test-metamorphic-run` | Standalone SQLancer-style **TLP + NoREC + DQP** logic-bug fuzzer targeting rich types (`BOOLEAN`, `UUID`, `JSONB`, `ENUM`, `ARRAY`), post-`ALTER TABLE`, `WITHOUT ROWID`, hybrid search (`fts_match` + `vec_flat`), and branching (`AS OF` + `MERGE BRANCH`) | **1,547/1,547 checks pass** (clean under ASan+UBSan) |
| `make test-tpch` | All **22 TPC-H queries** differentially verified against stock SQLite (8 tables, FKs, correlated subqueries, `EXISTS`/`NOT EXISTS`, views, `LEFT OUTER JOIN`, `HAVING`) | **22/22 pass** |
| `make test-json-suite` | **RFC 8259 `JSONTestSuite`** (318 files): `json_valid`, `json`, and `json(jsonb())` semantic roundtrip | **95/95 `y_*` accepted, 188/188 `n_*` rejected, 0 `jsonb` roundtrip diffs, 0 crashes** |
| `make test-slt-all` | Full **622-file `cwida/sqllogictest`** corpus (~5.94M queries, parallel) | **5,939,876 / 5,939,879 (99.9999%)**, **621/622 files clean**, 0 MVCC-only failing files, 0 crashes |
| `make test-turso-conformance` | **Turso/Limbo `.sqltest`** SQLite conformance corpus (424 writable files, modern SQLite features) | **7,236 / 9,728 (74.38%)**, 0 crashes, 0 hangs |
| `make test-sqlite-tcl` | **SQLite public-domain TCL regression suite** (`sqlite/sqlite` `test/*.test`, 194 core files via `tclsh` shim, filtered to assertions passing on stock SQLite) | **18,016 passed** across 180 active files (62 files 100% clean, 0 timeouts) |

Run all passing regression gates at once:

```sh
make test-sql-suites-green SQLITE_PREFIX=/opt/homebrew/opt/sqlite
```

Sanitizer targets:

```sh
make build/test_isolation_ssi_asan build/test_metamorphic_asan
./build/test_isolation_ssi_asan
./build/test_metamorphic_asan
```

## Key Findings From Initial Run

- **`sqllogictest` (5.94M queries — only 4 distinct root causes explain all 6,546 failures):**
  1. Parenthesized `FROM` join expressions (`FROM (t1 CROSS JOIN t2)`) rejected by parser (`expected SELECT near 'tab0'`).
  2. Constant-only projection with `GROUP BY` on multi-table joins (`SELECT -10 FROM t2, t1, t2 GROUP BY ...`) collapses to 1 row instead of 1 row per group.
  3. `sum(DISTINCT x)` overflows to float instead of returning `integer overflow`.
  4. `REINDEX` statement not yet parsed.
- **SQLite public-domain TCL suite (`with5.test`):**
  - Infinite loop / hang on illegal mixed `UNION ALL` + `UNION` multi-term recursive CTE (`with5-120`; SQLite rejects with `circular reference: closure`).
  - `ALTER TABLE ... ADD COLUMN` on `STRICT` tables accepts invalid `DEFAULT` values (`strict1-10.4`), and `ADD COLUMN ... CHECK(c IS NOT NULL)` does not reject existing rows (`strict1-10.10`).
  - `NATURAL FULL JOIN`, `WINDOW ... EXCLUDE`, ordered aggregates (`group_concat(a ORDER BY b)`), `CREATE VIEW v(col_list) AS ...`, schema-qualified `CREATE TRIGGER temp.tr ...`, and `if(...)` alias for `iif(...)` are missing.
- **Turso SQLite conformance suite:**
  - Row-value expressions (`(a, b) IN (SELECT x, y ...)`), named `WINDOW w AS (...)`, partial/expression indexes (`CREATE INDEX ... WHERE ...`), `UPDATE tbl AS alias SET ...`, `pragma_*()` TVFs, `json_each`/`json_tree`/`json_group_object`/`json_error_position`, recursive CTEs without the `RECURSIVE` keyword, and `CREATE TABLE ... AS SELECT` (CTAS).
- **JSON (`JSONTestSuite`):**
  - Strict RFC 8259 compliant (`95/95 y_*`, `188/188 n_*`, `0` JSONB roundtrip diffs); intentionally stricter than SQLite's JSON5 extensions (`+1`, trailing commas, `NaN`/`Inf`, depth >256).
