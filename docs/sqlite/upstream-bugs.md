# SQLite bugs found by our differential tests

These are wrong or surprising answers in upstream SQLite, found while tracing
differences between it and this engine. Each script runs in a plain `sqlite3`
shell on an empty database. Versions were checked on 2026-12-23 with the CLI
(3.45.1) and the `apsw` builds of 3.46.1, 3.47.0, 3.47.2, 3.48.0, 3.49.0,
3.49.2, 3.50.0, 3.50.4, 3.51.0, 3.51.3, 3.53.0–3.53.4, 3.54.0, 3.54.1 and 3.55.0.
Releases not in that list were not tested.

| # | Problem | Wrong in | Status in 3.55.0 | File it? |
| :-- | :-- | :-- | :-- | :-- |
| 1 | `-0.0` cannot be stored in a `STRICT` integer column | 3.55.0 | **Present** | **Yes**, as a question: it may be intended |
| 2 | `EXISTS` with `OFFSET` returns skipped rows | 3.51.0 – 3.53.0 | Fixed in 3.53.1 | No |
| 3 | `NOT IN` misses a `NULL` at the end of a `DESC` index | 3.45.1 or earlier – 3.53.4 | Fixed in 3.54.0 | No |
| 4 | `max()` in a subquery returns a value that is not the maximum | 3.45.1 or earlier – 3.53.4 | Fixed in 3.54.0 | No |
| 5 | A sliding window `max()` ignores its `FILTER` | 3.45.1 or earlier – 3.47.2 | Fixed in 3.48.0 | No |
| 6 | `COUNT(*)` turns into text or a real | 3.45.1 or earlier – 3.53.4 | Fixed in 3.54.0 | No |

Only the first is worth a new report. The others matter to anyone who compares
against, or ships, an older SQLite. This repository's fuzzer uses the system
library, which is 3.45.1 on Ubuntu 24.04. It asks SQLite again on plain copies
of the tables when the two disagree, so most of these show up as `excused`
lines and not as failures.

Reports go to the [SQLite forum](https://sqlite.org/forum). Nothing here has
been sent.

---

## 1. `-0.0` is stored as REAL in INTEGER columns, and `STRICT` rejects it

Ready to paste:

> **3.55.0: -0.0 can no longer be inserted into an INTEGER column of a STRICT table**
>
> ```sql
> CREATE TABLE s(i INTEGER) STRICT;
> INSERT INTO s VALUES(-0.0);
> SELECT typeof(i), i FROM s;
>
> CREATE TABLE t(i INTEGER);
> INSERT INTO t VALUES(-0.0);
> SELECT typeof(i), quote(i) FROM t;
> ```
>
> 3.54.1 accepts both inserts and stores the integer 0. 3.55.0 fails the first
> one with "cannot store REAL value in INTEGER column s.i", and stores a REAL
> in the second (`real|0.0`).
>
> It looks like the `(ix || !signbit(pMem->u.r))` term that is new in
> `sqlite3VdbeIntegerAffinity()`. I can see the case for keeping the sign, but
> the effect on STRICT tables may not be intended: an application that computes
> `0.0 * -1` and stores it in an INTEGER column now gets a constraint error.
> datatype3.html says that a floating point value that can be represented
> exactly as an integer is converted to one, and I did not find the change in
> the 3.55.0 release notes. Is it intended?

Notes for whoever files it:

- The text `'-0.0'` behaves the same way. `'-0'` and `0.0` still become the integer 0.
- An `INTEGER PRIMARY KEY` still accepts `-0.0`.
- Comparisons, `DISTINCT` and `GROUP BY` still treat the value as 0.
- An older SQLite ticket (674385aeba91c774) argues that turning `-0.0` into 0
  loses information. The new behaviour may follow from that view.
- We have not checked the development trunk.

## 2. `EXISTS` with `OFFSET` returns rows it should skip

```sql
CREATE TABLE a(id INTEGER PRIMARY KEY);
CREATE TABLE b(y INTEGER);
INSERT INTO a VALUES(1),(2),(3);
INSERT INTO b VALUES(2),(2),(3);
SELECT id FROM a WHERE EXISTS (SELECT 1 FROM b WHERE b.y = a.id) LIMIT 5 OFFSET 1;
```

Expected `3`. Versions 3.51.0 to 3.53.0 return `2` and `3`. A row that matches
the subquery more than once seems to use up the offset with its first match and
then be returned for its second. The 3.53.1 release notes list a fix to the
EXISTS-to-JOIN optimization.

## 3. `NOT IN` misses a `NULL` at the end of a `DESC` index

```sql
CREATE TABLE b(y INTEGER);
CREATE INDEX b_y ON b(y DESC);
INSERT INTO b VALUES(1),(NULL);
SELECT 5 WHERE 5 NOT IN (SELECT y FROM b);
```

Expected no rows, because `5 NOT IN (1, NULL)` is unknown. Versions up to
3.53.4 return `5`. Without the index, or with an ascending one, they are right.

## 4. `max()` in a subquery returns a value that is not the maximum

```sql
CREATE TABLE a(n NUMERIC);
CREATE TABLE b(s TEXT);
INSERT INTO a VALUES(10);
INSERT INTO b VALUES('10'),('10.0');
SELECT (SELECT max(b.s) FROM b WHERE b.s = a.n) FROM a;
```

Expected `10.0`: both rows match, and it is the larger text. Versions up to
3.53.4 return `10`, whichever value was inserted first.

## 5. A sliding window `max()` or `min()` ignores its `FILTER`

```sql
CREATE TABLE t(id INTEGER PRIMARY KEY, x INTEGER);
INSERT INTO t VALUES(1,10),(2,99),(3,20);
SELECT max(x) FILTER (WHERE x < 50)
       OVER (ORDER BY id ROWS BETWEEN 1 PRECEDING AND CURRENT ROW) FROM t;
```

Expected `10`, `10`, `20`. Versions up to 3.47.2 return `10`, `99`, `99`.

## 6. `COUNT(*)` turns into text or a real

```sql
CREATE TABLE t(g INTEGER);
CREATE TABLE u(s TEXT);
CREATE INDEX u_s ON u(s);
INSERT INTO t VALUES(1),(1),(2);
INSERT INTO u VALUES('2');
SELECT g, typeof(n), n > 5
  FROM (SELECT g, COUNT(*) AS n FROM t GROUP BY g
        HAVING EXISTS (SELECT 1 FROM u WHERE s = n));
```

Expected `1|integer|0`. Versions up to 3.53.4 return `1|text|1`: looking the
count up in an index on a text column changes the count itself to text, and
then any text is greater than any number. An index on a `REAL` column makes it
a real in the same way. Without the index the answer is right.
