# Hybrid Search on `sqlite-mvcc`: CoW Full-Text (BM25) + Vector (IVF-SQ8 / RaBitQ) + SQL Planner

## Summary

`sqlite-mvcc` already provides a Z3-verified, copy-on-write MVCC/SSI storage engine (`sqlite/mvcc.rkt`, `sqlite/kbtree.rkt`, `sqlite/cow-format.rkt`), an S3/R2 object-storage backend with aligned Range GETs and `DB_WAIT_IO` async fibers (`sqlite/s3_store.c`), zero-copy branching and `O(changed-pages)` structural diff (`sqlite/branch.rkt`), storage-agnostic CDC (`sqlite/repl-format.rkt`), `ATTACH` pushdown, and freestanding `wasm32`/`wasm64` compilation.

This document specifies native **hybrid search** — combining **lexical BM25 full-text search**, **approximate & exact vector similarity search**, and **relational SQL metadata filtering + rank fusion** — built directly onto `sqlite-mvcc`'s existing Format 5 CoW storage and zero-unsafe `#lang bedrock` kernel.

### Design Principles

1. **Zero on-disk format break (`COW_FORMAT_VERSION` stays 5).** Both FTS and vector indexes are stored inside first-class `IndexSlot`s (`(Shared KBNode)`) in `DbRoot.indexes`, persisting their `CREATE INDEX ... USING ...` DDL SQL verbatim in `IndexSlot.sql`. Existing databases remain 100% compatible, and **branching, immutable snapshots, `O(changed-pages)` diff, branch-safe GC sweep, S3/R2 CAS, `.shm` multi-process sync, `sqlite3_backup`, `ATTACH`, logical replication (`db_repl_*`), and WASM** all work automatically.
2. **Zero shared-counter write contention (true concurrent writers).** Disjoint document inserts must *never* collide on a global corpus-stats row (`SQLITE_BUSY_SNAPSHOT`). Exact corpus document count `N` and per-term document frequency `DF(t)` are derived in `O(log N)` from `kbtree.rkt`'s exact `subtree-count`; average document length `avgdl` is computed deterministically from the MVCC snapshot without mutating a hot counter.
3. **CoW- and object-storage-native layouts (no pointer-chasing HNSW).** Both search indexes are inverted, block-friendly, and bounded to 1–3 parallel Range GET waves over S3/R2 via `DB_WAIT_IO` async fibers, with minimal CoW write amplification on incremental writes.
4. **Zero-unsafe Bedrock core.** Tokenization, stemming, query parsing, BM25 / Block-Max WAND scoring, vector binary codecs, SIMD distance kernels, IVF centroid training, and RRF fusion live in 0-unsafe `#lang bedrock` modules verified by `bedrockc` + Z3 `QF_BV`.
5. **Planner-integrated filtering.** Because the SQL planner owns both relational `kbtree` indexes (with exact `subtree-count` selectivity) and search indexes, it can switch cost-based between **pre-filtered exact scoring** (high selectivity) and **index-driven ANN/BM25 + filtering** (low selectivity).

---

## SQL Surface

### DDL

Search indexes are declared as typed secondary indexes using `CREATE INDEX ... USING <method>(...) [WITH (...)]`:

```sql
-- Lexical Full-Text Search index over one or more TEXT columns (up to 16 columns)
CREATE INDEX [IF NOT EXISTS] docs_fts ON docs
  USING fts(title, body)
  [WITH (tokenizer = 'unicode61', stemmer = 'porter', weights = '2.0,1.0')];

-- Vector similarity index (IVF with SQ8 or RaBitQ quantization, or exact flat)
CREATE INDEX [IF NOT EXISTS] docs_vec ON docs
  USING vec_ivf(embedding)
  [WITH (dims = 1536, metric = 'cosine', quant = 'sq8', lists = 256)];

CREATE INDEX [IF NOT EXISTS] docs_vec_flat ON docs
  USING vec_flat(embedding)
  [WITH (dims = 1536, metric = 'cosine')];
```

Rules:
- `CREATE UNIQUE INDEX ... USING fts|vec_*` is rejected with `SQLITE_ERROR`.
- `DROP INDEX`, `DROP TABLE`, `ALTER TABLE`, and transactional DDL rollback/savepoints apply identically to B-tree indexes.
- Standard B-tree query planning, unique checks, and `PRAGMA integrity_check` dispatch on `IndexMeta.index-kind` (`IDX_BTREE = 0`, `IDX_FTS = 1`, `IDX_VEC_FLAT = 2`, `IDX_VEC_IVF = 3`) so relational plans never misuse a search index as a sorted column index.

### Querying & Built-in SQL Functions

#### Lexical Search (Phase 1)

```sql
-- Indexed BM25 search with relational filters
SELECT id, title,
       fts_bm25('docs_fts', 'copy on write') AS score,
       fts_snippet(body, 'copy on write', '<b>', '</b>', '...', 16) AS snip
FROM docs
WHERE tenant_id = 42
  AND fts_match('docs_fts', 'copy on write')
ORDER BY score DESC
LIMIT 10;
```

Supported functions & operators:
- `fts_match(index_name, query)` — boolean predicate (also supported via explicit rowid form `fts_match(index_name, rowid, query)` and infix `docs_fts MATCH 'query'` sugar). When present in a single-table `WHERE` clause, the engine executes indexed FTS retrieval in Bedrock, caches the `(rowid -> score, rank)` hit map on the query's `ExecEnv`, and fetches only matching rows by `rowid`.
- `fts_bm25(index_name, query [, k1 [, b]])` — Okapi BM25 relevance score (higher = more relevant; defaults `k1 = 1.2`, `b = 0.75`). Reads directly from the hit map when `fts_match` drove the scan, with exact fallback evaluation otherwise.
- `fts_rank(index_name, query)` — 1-based ordinal rank within the FTS result set (`NULL` if non-matching), for direct use in `hybrid_rrf`.
- `fts_snippet(text, query [, open_tag [, close_tag [, ellipsis [, max_tokens]]]])` — extracts the best matching window from `text` with highlighted query terms.
- `fts_highlight(text, query [, open_tag [, close_tag]])` — returns full `text` with matched terms wrapped in `open_tag`/`close_tag`.
- `fts_tokens(text [, stemmer])` — space-separated normalized tokens for debugging and testing.

**FTS Query Grammar** (0-unsafe Bedrock recursive-descent parser):
- Implicit `AND`: `'mvcc sqlite'` → `mvcc AND sqlite`
- Explicit uppercase boolean operators & grouping: `AND`, `OR`, `NOT`, `( ... )` (lowercase `and`/`or`/`not` remain searchable terms)
- Prefix wildcard: `'snap*'` → prefix range scan over normalized terms
- Column filter: `'title:mvcc'` → restricts posting matches using the posting's 16-bit `col_mask`
- Phrase query: `'"copy on write"'` → intersects constituent term postings, then verifies exact contiguous normalized token positions against candidate rows

#### Vector Search (Phases 2–3)

```sql
-- Vector construction & exact distance primitives (raw little-endian IEEE-754 f32 BLOB)
SELECT id, title, vec_distance_cosine(embedding, vec_f32('[0.1, 0.2, ...]')) AS dist
FROM docs
WHERE tenant_id = 42
  AND vec_match('docs_vec', ?1, 20)
ORDER BY dist ASC
LIMIT 10;
```

Supported functions:
- Codecs & utilities: `vec_f32(json_or_blob)`, `vec_f16(v)`, `vec_i8(v)`, `vec_dims(v)`, `vec_norm(v)`, `vec_normalize(v)`, `vec_to_json(v)`
- Distance metrics: `vec_distance_cosine(a, b)`, `vec_distance_l2(a, b)`, `vec_distance_dot(a, b)`, `vec_distance_hamming(a, b)`
- Indexed search: `vec_match(index_name, query_vec, k [, nprobe])`, `vec_rank(index_name, query_vec, k [, nprobe])`

Raw packed little-endian `f32` `BLOB` is the canonical wire representation (zero-copy interop with `sqlite-vec`, NumPy `tobytes()`, Rust `&[f32]`, C `float*`, and browser JS `Float32Array`).

#### Hybrid Fusion (Phase 4)

```sql
SELECT id, title,
       hybrid_rrf(fts_rank('docs_fts', ?1), vec_rank('docs_vec', ?2, 50), 60) AS score
FROM docs
WHERE tenant_id = 42
  AND (fts_match('docs_fts', ?1) OR vec_match('docs_vec', ?2, 50))
ORDER BY score DESC
LIMIT 10;
```

- `hybrid_rrf(rank_a, rank_b [, k])` — Reciprocal Rank Fusion: `coalesce(1.0 / (k + rank_a), 0.0) + coalesce(1.0 / (k + rank_b), 0.0)` (default `k = 60.0`), scale-free and tolerant of `NULL` ranks (items found by only one retriever).
- `hybrid_linear(score_a, score_b [, alpha])` — weighted linear combination `alpha * score_a + (1 - alpha) * score_b`.

---

## Storage Layout (Format 5 CoW `kbtree`)

Every search index occupies one `IndexSlot` in `DbRoot.indexes` backed by `sqlite/kbtree.rkt`. All subspaces are separated by a 1-byte key namespace tag.

### 1. FTS Index Namespace (`IDX_FTS`)

| Tag | Key Bytes | 64-bit `rowid` Slot Payload | Notes |
|---|---|---|---|
| `0x01` | `0x01 \| term_utf8 \| 0x00 \| ordered_be64(rowid)` | `(tf : u16 << 48) \| (col_mask : u16 << 32) \| (doc_len : u32)` | **Inverted posting entry.** `ordered_be64(r) = (u64)r ^ 0x8000000000000000` BE. Normalized tokens never contain `0x00`, so the separator is unambiguous. |
| `0x02` | `0x02 \| ordered_be64(rowid)` | `doc_len : i64` | **Per-document length entry.** One entry per indexed row. |
| `0x03` | `0x03 \| term_utf8 \| 0x00 \| ordered_be64(max_rowid)` | `(max_tf : u16 << 48) \| (block_cnt : u16 << 32) \| (min_dl : u32)` | *(Phase 1b)* **Block-Max WAND summary** per 64-posting chunk for skipping cold R2 leaves. |

#### Why This Layout Fits `sqlite-mvcc` So Well

- **Zero format changes & full inline-delta support:** `0x01` and `0x02` store everything in `(key : Bytes, rowid : i64)` with empty `val`, so small document commits even fit inside `meta/head`'s 1,960-byte inline delta buffer (1 conditional `PUT meta/head`, 0 segment `PUT`s on S3/R2).
- **Automatic prefix compression:** `kbtree.rkt` computes per-leaf `LCP(keys[0], keys[count-1])`, stripping the repeated `0x01 | term | 0x00` prefix across all postings on a 4 KiB leaf page automatically.
- **`O(log N)` exact `N` and `DF(term)`:**
  - `N = kbtree-count-range([0x02], [0x03])`
  - `DF(term) = kbtree-count-range([0x01 | term | 0x00], [0x01 | term | 0x01])`
  - Both read only internal `subtree-count` fields — zero leaf reads!
- **Deterministic, contention-free `avgdl`:**
  - For `N <= 256`: exact sum over `0x02` entries (1–4 leaves, `< 5 µs`).
  - For `N > 256`: deterministic stratified sample of 64 entries via `kbtree-nth` at ranks `floor(i * N / 64)`. Zero shared-counter writes means **disjoint concurrent writers never conflict (`SQLITE_BUSY_SNAPSHOT`)**, even when inserting documents that share common English words (because keys end in distinct `rowid`s).
- **True serializable phantom detection:** A read-write transaction scanning `[0x01 | term | 0x00 .. 0x01 | term | 0x01]` registers a normal `IdxReadRangeEntry`, so concurrent insertion of a new matching document is caught by SSI.
- **Exact incremental `UPDATE` / `DELETE`:** `delete-row-from-indexes` re-tokenizes `old-row` deterministically and deletes its exact `(0x01, term, old_rowid)` and `(0x02, old_rowid)` entries — zero forward-index bloat and zero zombie tombstones.

#### BM25 Scoring Formula

For query terms $q_1, \dots, q_m$ and document $d$ of length $|d|$:

$$\text{IDF}(t) = \ln\!\left(1 + \frac{N - \text{df}(t) + 0.5}{\text{df}(t) + 0.5}\right)$$

$$\text{BM25}(d, q) = \sum_{t \in q} \text{IDF}(t) \cdot \frac{\text{tf}_w(t, d) \cdot (k_1 + 1)}{\text{tf}_w(t, d) + k_1 \cdot \left(1 - b + b \cdot \frac{|d|}{\text{avgdl}}\right)}$$

where $\text{tf}_w(t, d) = \text{tf}(t, d) \cdot \max_{c \in \text{col\_mask}(t, d)} w_c$ applies optional per-column weights (`WITH (weights='2.0,1.0')`, default `1.0`). Using the non-negative Lucene/BM25+ IDF variant $\ln(1 + \dots)$ guarantees scores are always $\ge 0$ even on tiny 1–2 document corpora.

### 2. Vector Index Namespace (`IDX_VEC_FLAT` / `IDX_VEC_IVF`, Phases 2–3)

`KLeafNode` (`sqlite/kbtree.rkt`) and `cow-kbleaf-encode` (`sqlite/cow-format.rkt`) already serialize arbitrary `val : Bytes` payloads per key inside Format 5. Extending `IdxWriteEntry` (`sqlite/mvcc.rkt`) with `val : Bytes` (bypassing the 1,960-byte inline delta buffer whenever `bytes-len(val) > 0`, which triggers a standard physical CoW flush) lets vector blocks live in the exact same `IndexSlot` without bumping `COW_FORMAT_VERSION`:

| Tag | Key Bytes | `rowid` Slot | `val : Bytes` Payload | Purpose |
|---|---|---|---|---|
| `0x10` | `0x10 \| chunk_be32` | `0` | Index metadata + coarse centroids (3.5 KiB chunks) | Hot centroid table (cached in RAM / Tier-2 NVMe after 1st query). |
| `0x11` | `0x11 \| centroid_be32 \| ordered_be64(rowid)` | `rowid` | Quantized code (`sq8`: `dims` B + `(min, scale)`; `rabitq`: `ceil(dims/8)` B + rescale stats; `f16`: `2*dims` B) | Incremental per-cluster entry (1 B-tree path on `INSERT`). |
| `0x12` | `0x12 \| centroid_be32 \| block_be32` | `count` | Packed contiguous block (up to 3.5 KiB) of `(rowid, quantized_code)` pairs | Compacted cluster blocks built on `CREATE INDEX` / `REINDEX` / compaction for minimal R2 Range GETs. |
| `0x13` | `0x13 \| ordered_be64(rowid)` | `centroid_id` | *(empty)* | Reverse map (`rowid -> centroid_id`) for `O(log N)` incremental `UPDATE`/`DELETE`. |
| `0x14` | `0x14 \| ordered_be64(rowid)` | `rowid` | Quantized code | Unclustered delta staging buffer for inserts prior to centroid training (exact-scanned on every query). |

#### Query Execution Path for `IDX_VEC_IVF` (S3/R2 & Native)

1. **Coarse routing (local SIMD, `< 0.2 ms`):** Load `0x10` centroids (cached hot), score query vector against all $L$ centroids, select top `nprobe` clusters (default `min(L, max(8, ceil(sqrt(L))))`).
2. **Parallel cluster fetch (1 RTT over R2 via `DB_WAIT_IO`):** Issue `nprobe` range reads over `0x11`/`0x12` (plus `0x14` delta tier) concurrently using `s3_store.c` async pipelining + single-flight Range GET coalescing.
3. **Stage 1 coarse SIMD scan:** Compute quantized approximate distances across all candidates in the `nprobe` clusters using Bedrock portable SIMD:
   - `sq8`: `(Simd i8 16)` / `(Simd i16 16)` / `(Simd i32 8)` dot/L2 (works on Bedrock's current integer SIMD immediately).
   - `rabitq` (1-bit + unbiased rescaling): `(Simd u64 4)` XOR + `popcount` (32× compression, ~20 vectors per 4 KiB page!).
   - Retain top `rerank_k = max(4 * K, 32)` candidate rowids in a fixed bounded max-heap.
4. **Stage 2 exact rerank (1 RTT over R2):** Fetch exact `f32`/`f16` vectors for only the `rerank_k` candidates from the primary table, compute exact cosine/L2/dot distance, return exact top `K`.

### 3. Cost-Based Hybrid Planner (Phase 4)

In `sqlite/engine/select.brk`:
1. Recognize search predicates (`fts_match`, `MATCH`, `vec_match`, and `OR` combinations of both) alongside relational `WHERE` predicates.
2. Estimate relational filter selectivity using existing `kbtree` range counts (`mvcc_tx_idx_range_count_est` / `mvcc_engine_idx_range_count_fast`).
3. **Selectivity switch:**
   - If relational predicates narrow candidates to `<= PREFILTER_CUTOFF` (default `2,048` rows): materialize filtered rowids via the relational index and run exact lexical/vector scoring directly (100% recall, zero wasted ANN probes).
   - Otherwise: run indexed FTS and/or IVF search (with adaptive over-fetch `limit * 4` when post-filtering is present, expanding `k` / `nprobe` if fewer than `LIMIT` survive), fuse via RRF or linear blend, fetch surviving rows from primary B+Tree, and attach per-rowid score/rank maps to `ExecEnv` for `O(1)` projection of `fts_bm25()`, `fts_rank()`, `vec_rank()`, and `hybrid_rrf()`.

---

## Module Architecture

| Module | Layer | Unsafe? | Responsibility |
|---|---|---|---|
| `sqlite/fts.rkt` | `#lang bedrock` | **0 unsafe** | Unicode/ASCII tokenizer, Porter stemmer, FTS query AST & recursive-descent parser, `0x01`/`0x02` key codecs, BM25 scorer, posting-list set algebra (`AND`/`OR`/`NOT`/prefix/column-filter/phrase verification), snippet & highlight generator |
| `sqlite/vec.rkt` | `#lang bedrock` | **0 unsafe** | `f32`/`f16`/`sq8`/`rabitq` vector codecs, JSON↔blob conversion, SIMD cosine/L2/dot/Hamming kernels, exact top-K heap |
| `sqlite/vec-ivf.rkt` | `#lang bedrock` | **0 unsafe** | Mini-batch k-means centroid trainer, `0x10`–`0x14` CoW `kbtree` cluster codecs, delta staging, 2-stage quantized scan + exact rerank |
| `sqlite/sql-parser-ddl.rkt` & `sqlite/sql-parser.rkt` | `#lang bedrock` | **0 unsafe** | Parse `CREATE INDEX ... USING <method>(cols) [WITH (...)]` and infix `MATCH` expressions |
| `sqlite/core_bridge.rkt` | `#lang bedrock` | FFI boundary only | Export `mvcc_fts_*` and `mvcc_vec_*` C-ABI entry points (native + `wasm32`/`wasm64`) |
| `sqlite/engine/*.brk` | `#lang bedrock/abi` | Audited ABI | `IndexMeta.index-kind`, transactional DDL/DML maintenance in `insert-row-into-indexes` / `delete-row-from-indexes` / `stage-populated-index`, query planner pushdown, SQL scalar functions |

---

## Phased Implementation Roadmap

### Phase 1 — Full-Text Search & BM25 (`sqlite/fts.rkt` + Engine Integration)
- [x] `sqlite/fts.rkt`: 0-unsafe Bedrock tokenizer, Porter stemmer, FTS query parser (`AND`/`OR`/`NOT`/parens/prefix/column-filter/phrase), `0x01`/`0x02` key/payload codecs, BM25 scorer, `fts_snippet` / `fts_highlight`, posting-list evaluator over `TxState` / `DbRoot` (`kbtree` + `subtree-count` exact `N`/`DF` + deterministic `avgdl`).
- [x] Parser & DDL: `CREATE INDEX ... USING fts(cols) [WITH (...)]` in `sqlite/sql-parser-ast.rkt`, `sqlite/sql-parser-ddl.rkt`, `sqlite/engine/types.brk`, `sqlite/engine/catalog.brk`, `sqlite/engine/index.brk`, plus guarding all B-tree planner/integrity loops against `index-kind != IDX_BTREE`.
- [x] Transactional DML: automatic incremental indexing on `INSERT`, `UPDATE`, `DELETE`, `REPLACE`, `CREATE INDEX` backfill, `DROP INDEX`, `SAVEPOINT`/`ROLLBACK`, `VACUUM`, `sqlite3_backup`, and `db_repl_*` replay.
- [x] Querying: `fts_match`, `fts_bm25`, `fts_rank`, `fts_snippet`, `fts_highlight`, `fts_tokens`, `hybrid_rrf`, `hybrid_linear`, infix `MATCH`, `EXPLAIN QUERY PLAN`, and index-driven `WHERE fts_match(...)` execution in `sqlite/engine/ranges.brk` + `sqlite/engine/fts.brk` (avoiding full table scans, including `ATTACH`ed DBs!).
- [x] Verification: Bedrock unit tests (`define-test`), native C test suite (`tests/test_fts.c`: BM25 ranking, boolean/prefix/column/phrase queries, concurrent multi-threaded writers + SSI phantom tests, persistence across reopen, `ATTACH`, `mem://` S3 + branching + diff, logical replication, ASan/TSan), and `wasm32` target proof check.

### Phase 2 — Vector Primitives, Codecs & Exact SIMD Search (`sqlite/vec.rkt`)
- [x] `sqlite/mvcc.rkt`: extend `IdxWriteEntry` to carry optional `val : Bytes` through `tx-idx-put-val`, overlays, delete-only range scans, bulk builds, and physical CoW flush (bypassing inline delta when non-empty; Format 5 unchanged).
- [x] `sqlite/vec.rkt`: 0-unsafe freestanding IEEE-754 `vec-sqrt`, `f32`/`f16`/`sq8`/`bit` codecs, JSON↔blob conversion, 16-wide portable SIMD SQ8 (`(Simd u8 16)`/`(Simd u16 8)`/`(Simd u32 4)`), 4-wide `(Simd f64 4)` exact `f32` cosine/L2/dot, and hardware `popcnt` 1-bit/Hamming kernels + bounded top-K heap.
- [x] `CREATE INDEX ... USING vec_flat(col) WITH (dims=..., metric=..., quant=...)` + 2-stage exact `f32` reranking for quantized (`sq8`/`bit`) indexes + SQL scalar functions (`vec_f32`, `vec_to_json`, `vec_dims`, `vec_norm`, `vec_normalize`, `vec_f16`/`vec_from_f16`, `vec_sq8`/`vec_from_sq8`, `vec_bit`, `vec_dot`, `vec_distance_*`, `vec_match`, `vec_rank`, `vec_distance`) + indexed `VECTOR INDEX` and `HYBRID INDEX (fts OR vec)` pushdown.
- [ ] Optional `bedrockc` enhancement: add `(Simd f32 4)` and `(Simd f32 8)` vector lanes for native NEON/AVX2 `f32` reranking.

### Phase 3 — CoW IVF-SQ8 / IVF-RaBitQ Approximate Vector Index (`sqlite/vec-ivf.rkt`)
- [x] Extend `IdxWriteEntry` in `sqlite/mvcc.rkt` to carry optional `val : Bytes` (bypassing inline delta when non-empty; Format 5 unchanged).
- [x] Implement `sqlite/vec-ivf.rkt`: deterministic k-means++ + spherical/Euclidean Lloyd centroid trainer, `0x10`–`0x14` CoW layouts (3.5 KiB centroid chunks, `0x12` zero-copy packed SIMD cluster blocks, `0x11` incremental entries + anti-resurrection packed tombstones, `0x13` reverse map, `0x14` unclustered delta tier), 2-pass parallel `kbtree-prefetch-range-cached` + Stage-2 parallel `rowid` prefetch over S3/R2, `PRAGMA vec_compact` / `PRAGMA vec_info`, and per-query `nprobe` override.
- [x] Recall@10 and QPS benchmarks vs brute-force across `sq8`, `bit` (RaBitQ), `f16`, and `f32` (`tests/test_vec_ivf.c`: 1.000 Recall@10 on 1,000 × 64d clustered vectors, 0 SSI conflicts under 4 concurrent writers, ASan/TSan/wasm32 clean).

### Phase 4 — Hybrid Planner, Block-Max WAND & Live Browser R2 Demo
- [x] Cost-based pre-filter vs index-driven switch in `sqlite/engine/ranges.brk` + `sqlite/engine/vec.brk` + `sqlite/engine/index.brk` using `kbtree` `subtree-count` selectivity (`VEC_PREFILTER_CUTOFF = 2048`), adaptive 3-round post-filter over-fetch (`4x -> 16x -> exhaustive`, widening IVF `nprobe`), and `EXPLAIN QUERY PLAN` reporting (`+ VECTOR PREFILTER` / `+ HYBRID PREFILTER`).
- [x] `hybrid_rrf()` and `hybrid_linear()` fusion, combined `fts_match(...) OR vec_match(...)` indexed execution plan (`SEARCH ... USING HYBRID INDEX`), and source-attribution pushdown in `expr-referenced-srcs-ex` for single-table and multi-table joins.
- [x] Phase 1b Block-Max WAND (`0x03` 64-posting summary blocks + `0x04` watermark + `0x05` contention-free dirty overrides) in 0-unsafe `sqlite/fts.rkt` for both single-term and multi-term `OR` top-K queries, `fts_match(idx, query, limit)`, `PRAGMA fts_optimize` / `PRAGMA fts_info`, and automatic WAND build on `CREATE INDEX ... USING fts(...)` (`>= 128` docs).
- [x] Live Hybrid Search + zero-copy branching demo in `web/index.html` (`Seed Hybrid` multi-tenant KB with BM25 FTS + IVF-SQ8 + RRF snippets + pre-filter chips + `.branches` chip) running on freestanding `wasm32` (`tests/test_hybrid_phase4.c` passing on native, ASan, TSan, and `wasm32`).
