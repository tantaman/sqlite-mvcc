# Hybrid Search (Full-Text BM25 & CoW Vector Search)

MVCC SQLite includes native **Full-Text Search (BM25 + Block-Max WAND + code-aware tokenizer)** and **Copy-on-Write Vector Search (`vec_flat` and `vec_ivf` with SQ8 / 1-bit RaBitQ quantization)** integrated directly with the SQL planner — all implemented in zero-unsafe `#lang bedrock` ([`sqlite/fts.rkt`](../../sqlite/fts.rkt), [`sqlite/vec.rkt`](../../sqlite/vec.rkt), [`sqlite/vec-ivf.rkt`](../../sqlite/vec-ivf.rkt)).

Search indexes live inside standard Format 5 `IndexSlot`s (`(Shared KBNode)`), so **no on-disk format break** occurs and every MVCC feature — concurrent SSI writers, zero-copy branching & 3-way merge, S3/R2 parallel prefetch, `ATTACH`, `sqlite3_backup`, logical replication, and freestanding `wasm32` — works automatically.

For internal storage layout and algorithm details, see [`sqlite/HYBRID_SEARCH_DESIGN.md`](../../sqlite/HYBRID_SEARCH_DESIGN.md).

---

## 1. Creating Search Indexes (`CREATE INDEX ... USING`)

```sql
-- Full-Text Search index over 1..16 TEXT columns
CREATE INDEX [IF NOT EXISTS] docs_fts ON docs
  USING fts(title, body)
  [WITH (tokenizer = 'porter', weights = '2.0,1.0')];

-- Code-aware Full-Text Search index (camelCase, snake_case, acronyms, :: safe)
CREATE INDEX [IF NOT EXISTS] code_fts ON symbols
  USING fts(name, body)
  WITH (tokenizer = 'code', weights = '3.0,1.0');

-- Exact flat vector index (1 column)
CREATE INDEX [IF NOT EXISTS] docs_vec_flat ON docs
  USING vec_flat(embedding)
  WITH (dims = 1536, metric = 'cosine', quant = 'f32');

-- Approximate CoW IVF vector index with SQ8 or 1-bit RaBitQ quantization
CREATE INDEX [IF NOT EXISTS] docs_vec ON docs
  USING vec_ivf(embedding)
  WITH (dims = 1536, metric = 'cosine', quant = 'sq8', lists = 256, nprobe = 16);
```

- Supported methods (case-insensitive): `btree`, `fts` (alias `fts5`), `vec_flat`, `vec_ivf`.
- `CREATE UNIQUE INDEX ... USING fts|vec_flat|vec_ivf` is rejected with `SQLITE_ERROR`.
- `DROP INDEX`, `DROP TABLE`, `ALTER TABLE` (including `RENAME COLUMN`), `SAVEPOINT`/`ROLLBACK`, and incremental `INSERT`/`UPDATE`/`DELETE` maintain search indexes transactionally.

### `WITH (...)` Options

| Method | Option | Allowed Values & Defaults |
| :-- | :-- | :-- |
| `fts` | `tokenizer` | `'porter'` (default), `'code'`, `'unicode61'`, `'ascii'` (`unicode61`/`ascii` disable stemming unless `stemmer` is also set) |
| `fts` | `stemmer` | `'porter'`, `'code'`, `'none'` (overrides `tokenizer` when both are specified) |
| `fts` | `weights` | Comma-separated positive floats for up to 16 columns, e.g. `'2.0,1.0'` (default `1.0` per column) |
| `vec_flat`, `vec_ivf` | `dims` | **Required.** Integer in `1..65536` |
| `vec_flat`, `vec_ivf` | `metric` | `'cosine'` (default), `'l2'` (`'euclidean'`), `'dot'` (`'ip'`) |
| `vec_flat`, `vec_ivf` | `quant` | `'f32'` (default for `vec_flat`), `'f16'`, `'sq8'` (default for `vec_ivf`), `'bit'` (`'binary'`, `'rabitq'`) |
| `vec_ivf` | `lists` | Integer `1..4096` (default auto: `clamp(ceil(sqrt(N)), 1, min(N, 1024))`) |
| `vec_ivf` | `nprobe` | Integer `1..4096` (default runtime: `min(lists, max(8, ceil(sqrt(lists))))`) |

---

## 2. Full-Text Search (BM25, Code Tokenizer & Block-Max WAND)

```sql
SELECT id, title,
       fts_bm25('docs_fts', 'copy on write') AS score,
       fts_snippet(body, 'copy on write', '<b>', '</b>', '...', 16) AS snip
FROM docs
WHERE tenant_id = 42
  AND fts_match('docs_fts', 'copy on write')
ORDER BY score DESC
LIMIT 10;

-- Infix MATCH shorthand (also supports NOT MATCH)
SELECT id, title FROM docs WHERE docs_fts MATCH 'title:"copy on write" OR snap*';
```

### FTS Query Grammar

- **Implicit `AND`:** `'mvcc sqlite'` → `mvcc AND sqlite`
- **Boolean operators & grouping:** Uppercase `AND`, `OR`, `NOT`, `( ... )` (lowercase `and`, `or`, `not` remain normal searchable terms)
- **Prefix wildcard:** `'snap*'` (prefix range scan over normalized terms)
- **Column filter:** `'title:mvcc'`, `'title:snap*'`, `'title:"copy on write"'` (matched against the posting's 16-bit column mask)
- **Exact phrase:** `'"copy on write"'` (intersects postings, then verifies exact contiguous token positions)

### Code-Aware Tokenizer (`tokenizer = 'code'`)

Designed for source code search (used by `lang-maker codedb` and `/codedb`):

- Disables Porter stemming and preserves underscores inside identifiers.
- Emits **both** the lowercased full compound identifier (e.g. `parsehttprequest_v2`, `kbtree_scan_range`) **and** sub-tokens split on `_`, `lower->UPPER` (`camelCase`), `UPPER->UPPER+lower` acronyms (`HTTPRequest` → `http`, `request`), and `digit->alpha` (`v2Beta` → `v2`, `beta`).
- Ignores pure underscore runs (`___`) and treats C++/Rust `::` safely without misinterpreting `ns::fn` as an FTS column filter.

### FTS SQL Functions & Block-Max WAND

| Function | Description |
| :-- | :-- |
| `fts_match(idx, query [, limit])` | Boolean predicate driving indexed FTS execution (supports `schema.idx` on `ATTACH`ed DBs and explicit-rowid `fts_match(idx, rowid, query)`). Passing `limit` enables **Block-Max WAND** top-K skipping on single-term and flat `OR` queries. |
| `fts_bm25(idx, query [, k1 [, b]])` | Okapi BM25 relevance score with non-negative Lucene/BM25+ IDF `ln(1 + (N - df + 0.5)/(df + 0.5))` (defaults `k1 = 1.2`, `b = 0.75`; higher = more relevant). Reads from the per-query hit map in O(1) when `fts_match` drove the scan. |
| `fts_rank(idx, query)` | 1-based ordinal rank within the FTS hit set, or `NULL` if non-matching (for `hybrid_rrf`). |
| `fts_snippet(text, query [, open [, close [, ellipsis [, max_tokens [, stemmer]]]]])` | Best-matching highlighted window from `text` (defaults `'<b>'`, `'</b>'`, `'...'`, `16`, `'porter'`). |
| `fts_highlight(text, query [, open [, close [, stemmer]]])` | Full `text` with matching terms wrapped in `open`/`close`. |
| `fts_tokens(text [, stemmer])` | Space-separated normalized tokens (`stemmer`: `'porter'`/`1`, `'code'`/`2`, or `'none'`/`'unicode61'`/`'ascii'`/`'raw'`/`0`). |

- **Zero write contention:** Exact corpus size `N` and per-term document frequency `DF(t)` are computed in `O(log N)` from `kbtree` `subtree-count` without mutating any shared counter row. Average document length `avgdl` is exact for `N <= 256` and a deterministic stratified `kbtree-nth` sample for `N > 256`. Disjoint concurrent writers never conflict on common words.
- **Block-Max WAND:** 64-posting summary blocks are auto-built on `CREATE INDEX ... USING fts(...)` when `docs >= 128`, with contention-free dirty overrides for subsequent writes. Rebuild anytime with `PRAGMA fts_optimize('idx')` and inspect with `PRAGMA fts_info('idx')`.

---

## 3. Vector Search (`vec_flat` & `vec_ivf`)

Vectors use **raw packed little-endian IEEE-754 `f32` `BLOB`s** (zero-copy interop with `Float32Array`, NumPy `tobytes()`, Rust `&[f32]`, and `sqlite-vec`). All vector SQL functions also accept JSON array text (e.g. `'[0.1, 0.2, 0.3]'`).

```sql
INSERT INTO docs (id, tenant_id, embedding)
VALUES (1, 42, vec_f32('[0.12, -0.45, 0.88, 0.21]'));

SELECT id, title, vec_distance('docs_vec', ?1) AS dist
FROM docs
WHERE tenant_id = 42
  AND vec_match('docs_vec', ?1, 20, 16)
ORDER BY dist ASC
LIMIT 10;
```

### Vector SQL Functions

| Category | Functions |
| :-- | :-- |
| **Codecs & utilities** | `vec_f32(json_or_blob)`, `vec_to_json(v)`, `vec_dims(v)`, `vec_norm(v)`, `vec_normalize(v)`, `vec_f16(v)`, `vec_from_f16(b)`, `vec_sq8(v)`, `vec_from_sq8(b)`, `vec_bit(v)` |
| **Pairwise distances** | `vec_dot(a, b)`, `vec_distance_cosine(a, b)`, `vec_distance_l2(a, b)`, `vec_distance_dot(a, b)`, `vec_distance_hamming(a, b)`, `vec_distance_sq8(a, b [, metric])`, `vec_distance_bit(a, b [, metric])` |
| **Indexed search** | `vec_match(idx, query_vec, k [, nprobe])` (or `vec_match(idx, rowid, query_vec, k [, nprobe])`), `vec_rank(idx, query_vec, k [, nprobe])`, `vec_distance(idx, query_vec [, k [, nprobe]])` |

### `vec_ivf` Execution, Quantization & Reranking

1. **Coarse routing:** Deterministic k-means++ + Lloyd centroids (`0x10` chunks) select the top `nprobe` clusters.
2. **Parallel cluster prefetch:** Issues 2-pass parallel `kbtree-prefetch-range-cached` across all `nprobe` clusters (plus the `0x14` unclustered delta tier) over S3/R2 via `DB_WAIT_IO`.
3. **Portable SIMD coarse scan:** 16-wide integer SIMD (`(Simd u8 16)` / `(Simd u16 8)` / `(Simd u32 4)`) for `sq8`; 64-bit XOR + hardware `popcnt` for `bit` (1-bit RaBitQ, 32× compression); 4-wide `(Simd f64 4)` for `f32`.
4. **Stage-2 exact `f32` rerank:** For quantized indexes (`sq8`: `4×` candidates; `bit`/RaBitQ: `16×` candidates; floor `32`, cap `100,000`), prefetches exact `f32` vectors in parallel from the primary table and reranks for exact top-`k` order.
5. **Compaction / rebuild:** Run `PRAGMA vec_compact('idx')` or `PRAGMA vec_rebuild('idx')` to retrain centroids and pack incremental inserts/tombstones into zero-copy SIMD blocks (`0x12`).

---

## 4. Hybrid Fusion & Cost-Based Planner

Combine lexical and vector retrieval in one SQL query using `fts_match(...) OR vec_match(...)` and rank fusion:

```sql
SELECT id, title,
       hybrid_rrf(fts_rank('docs_fts', ?1), vec_rank('docs_vec', ?2, 50), 60) AS score,
       fts_snippet(body, ?1, '<mark>', '</mark>', '...', 20) AS snippet
FROM docs
WHERE tenant_id = 42
  AND (fts_match('docs_fts', ?1) OR vec_match('docs_vec', ?2, 50))
ORDER BY score DESC
LIMIT 10;
```

- `hybrid_rrf(rank_a, rank_b [, k])` — Reciprocal Rank Fusion: `coalesce(1.0 / (k + rank_a), 0.0) + coalesce(1.0 / (k + rank_b), 0.0)` (default `k = 60.0`; `NULL`-safe when only one retriever matched).
- `hybrid_linear(score_a, score_b [, alpha])` — `alpha * coalesce(score_a, 0.0) + (1.0 - alpha) * coalesce(score_b, 0.0)` (default `alpha = 0.5`).

### Pre-Filter vs. Adaptive Post-Filter

The planner uses `kbtree` `subtree-count` selectivity on relational predicates (`WHERE tenant_id = 42 AND ...`):

- **High selectivity (`<= 2,048` estimated rows):** Switches automatically to **pre-filtered exact search** (materializes the filtered rowids via the relational index / PK and scores exact `f32` distances & lexical matches with 100% recall). Use `INDEXED BY <vec_idx>` to override if needed.
- **Low selectivity (`> 2,048` rows):** Drives execution from the search index(es) with **4-round adaptive post-filter over-fetch** (starting at `clamp(4 * k, 32, 4096)` and expanding `k` and `nprobe` across rounds until `k` filtered rows survive).

### `EXPLAIN QUERY PLAN` & Maintenance `PRAGMA`s

`EXPLAIN QUERY PLAN` reports the chosen strategy directly:

- `SEARCH tbl USING FTS INDEX idx` / `SEARCH tbl USING FTS WAND INDEX idx`
- `SEARCH tbl USING VECTOR INDEX idx` / `SEARCH tbl USING VECTOR IVF INDEX idx`
- `SEARCH tbl USING HYBRID INDEX (fts_idx OR vec_idx)`
- `SEARCH tbl USING INDEX rel_idx (est_rows=E/T) + VECTOR PREFILTER vec_idx` (or `+ HYBRID PREFILTER (fts_idx OR vec_idx)`)

Maintenance and introspection `PRAGMA`s (all support `schema.` qualification on `ATTACH`ed DBs):

| `PRAGMA` | Returned Columns / Effect |
| :-- | :-- |
| `PRAGMA fts_info('idx')` | `(name, stemmer, docs, wand_blocks, dirty_overrides)` |
| `PRAGMA fts_optimize('idx')` | Atomically rebuilds Block-Max WAND summaries & clears dirty overrides; returns `(wand_blocks)` |
| `PRAGMA vec_info('idx')` | `(name, kind, dims, metric, quant, lists, nprobe, centroids, clustered_rows, delta_rows)` |
| `PRAGMA vec_compact('idx')` / `PRAGMA vec_rebuild('idx')` | Atomically retrains IVF centroids & compacts incremental entries/tombstones into packed SIMD blocks |

---

## 5. Tests & Benchmarks

```sh
# Unit, IVF, Phase 4 planner, and differential torture suites (also support _asan / _tsan / _ubsan)
make test-fts test-vec test-vec-ivf test-hybrid-phase4 test-hybrid-torture
./build/test_fts
./build/test_vec
./build/test_vec_ivf
./build/test_hybrid_phase4
./build/test_hybrid_torture

# 50K-scale Hybrid Search & stock SQLite FTS5 benchmark suite (5 workloads)
make bench-hybrid
./build/bench_hybrid --scale 50000
./build/bench_hybrid_fts5 --scale 50000
```
